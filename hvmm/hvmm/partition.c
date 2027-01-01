#ifdef HVMM_HOST_TEST
#include "host_shim.h"
#else
#include "hvmm.h"
#endif

//
// Discovered vid.sys layout, found once by signature scan and reused. Written once: the first
// scan to finish claims it and publishes Resolved last, so a reader never sees half of it.
//

static VM_LAYOUT g_DiscoveredLayout = { 0 };
static volatile LONG g_LayoutClaimed = 0;
static volatile LONG g_LayoutReady = 0;

//
// Read a pointer field and check that what it points at starts with Signature.
//

static BOOLEAN VidReadSigned(const VOID *Base, ULONG Offset, ULONG Signature, PCHAR *pObject)
{
	ULONG Found = 0;

	return VidReadField(Base, Offset, pObject) &&
		VidReadField(*pObject, 0, &Found) &&
		Found == Signature;
}

//
// Read the memory block of a "Gpar" object. It must carry the "Mb  " signature and name this
// partition as its owner.
//

static BOOLEAN VidReadOwnMblock(PVOID Context, const VOID *Gpar, ULONG Offset, PCHAR *pMblock)
{
	PVOID Owner = NULL;

	return VidReadSigned(Gpar, Offset, VID_SIG_MB, pMblock) &&
		VidReadField(*pMblock, VID_MB_PARTITION_OFFSET, &Owner) &&
		Owner == Context;
}

//
// One code unit of a partition friendly name: printable ASCII in the low byte (0x1d < c < 0x7f).
//

static BOOLEAN VidNameChar(UCHAR c)
{
	return (c > 0x1d) && (c < 0x7f);
}

//
// Find the FriendlyName offset inside the "Prtn" context. Scan [0x60..0x260) for
// two inline UTF-16 code units that look like a name (printable low byte, zero high byte) and
// whose partition id at name+0x200 is a small non-zero value.
//

static BOOLEAN VidScanNameOffset(PCHAR ctx, PULONG pNameOffset, PULONG pIdOffset)
{
	ULONG off;

	for (off = 0x60; off < 0x260; off += 8) {
		UCHAR p[8];
		ULONG64 id;

		if (!VidReadField(ctx, off, &p) || !VidReadField(ctx, off + 0x200, &id)) {
			continue;
		}
		if (p[1] != 0 || p[3] != 0 || p[5] != 0 || p[7] != 0) {
			continue;
		}
		if (!VidNameChar(p[0]) || !VidNameChar(p[2])) {
			continue;
		}
		if (id - 1 < 0xfffe) {
			*pNameOffset = off;
			*pIdOffset = off + 0x200;
			return TRUE;
		}
	}
	return FALSE;
}

//
// Find the GPAR_BLOCK_HANDLE offset inside the "Prtn" context, plus the count offset inside that
// handle. Scan [0x800..0x4000) for a pointer (the handle) whose GparArray at handle+0x8 holds,
// at index 0, a "Gpar" object. The count sits at handle+0x14 when the handle's owner
// (handle[0]) is itself a "Prtn" partition, else at +0x18.
//

static BOOLEAN VidScanGparHandleOffset(PCHAR ctx, PULONG pHandleOffset, PULONG pCountOffset)
{
	ULONG off;

	for (off = 0x800; off < 0x4000; off += 8) {
		PCHAR handle, gparArray, firstGpar, owner;

		if (!VidReadField(ctx, off, &handle) ||
			!VidReadField(handle, VID_HANDLE_GPAR_ARRAY_OFFSET, &gparArray) ||
			!VidReadSigned(gparArray, 0, VID_SIG_GPAR, &firstGpar)) {
			continue;
		}

		*pHandleOffset = off;
		*pCountOffset = VidReadSigned(handle, 0, VID_SIG_PRTN, &owner) ? 0x14 : 0x18;
		return TRUE;
	}
	return FALSE;
}

//
// Find the objMBlock offset inside a "Gpar" object. Scan [0x90..0x300) for a pointer to a
// "Mb  " block of this partition. SomeGpaOffset / VmmMemGpaOffset sit right after it.
//

static BOOLEAN VidScanObjMblockOffset(PCHAR ctx, PCHAR gpar, PULONG pObjMblockOffset, PCHAR *pMblock)
{
	ULONG off;

	for (off = 0x90; off < 0x300; off += 8) {
		if (VidReadOwnMblock(ctx, gpar, off, pMblock)) {
			*pObjMblockOffset = off;
			return TRUE;
		}
	}
	return FALSE;
}

//
// Find the host-PFN array offset inside a "Mb  " block. Scan [0x40..0x200) for a pointer whose
// entries (0x10 stride) start 1,2,3,4,5 in their low byte - the shape of the guest-to-host page
// map.
//

static BOOLEAN VidScanGuestGpaArrayOffset(PCHAR mblock, PULONG pArrayOffset)
{
	ULONG off;

	for (off = 0x40; off < 0x200; off += 8) {
		PCHAR arr;
		UCHAR e[0x51];

		if (VidReadField(mblock, off, &arr) && VidReadField(arr, 0, &e) &&
			e[0x10] == 1 && e[0x20] == 2 && e[0x30] == 3 && e[0x40] == 4 && e[0x50] == 5) {
			*pArrayOffset = off;
			return TRUE;
		}
	}
	return FALSE;
}

//
// Find the MEMORY_BLOCK_ARRAY offset inside the "Prtn" context. Scan [0x800..0x4000) for a
// pointer P whose element 1 (P+8) is a "Mb  " block. Best effort: only the mblock-info
// diagnostic path uses it, the read path does not.
//

static BOOLEAN VidScanMblockArrayOffset(PCHAR ctx, PULONG pArrayOffset)
{
	ULONG off;

	for (off = 0x800; off < 0x4000; off += 8) {
		PCHAR arr, mb;

		if (VidReadField(ctx, off, &arr) && VidReadSigned(arr, 8, VID_SIG_MB, &mb)) {
			*pArrayOffset = off;
			return TRUE;
		}
	}
	return FALSE;
}

//
// The GPAR array and its count, or FALSE.
//

static BOOLEAN VidReadGparArray(PCHAR ctx, PVM_LAYOUT Layout, PCHAR *pArray, PULONG pCount)
{
	PCHAR handle;

	return VidReadField(ctx, Layout->GparHandleOffset, &handle) &&
		VidReadField(handle, VID_HANDLE_GPAR_ARRAY_OFFSET, pArray) &&
		VidReadField(handle, Layout->GparCountOffset, pCount) &&
		*pCount <= VID_MAX_GPAR_COUNT;
}

//
// True when this partition is a full, host-page-backed VM: a GPAR handle that leads to a "Gpar"
// object, whose memory block is this partition's and has a host-PFN array. Re-checked per
// partition against the cached offsets.
//

static BOOLEAN VidValidateFullVm(PCHAR ctx, PVM_LAYOUT Layout)
{
	PCHAR gparArray, gpar, mblock, pfns;
	ULONG count, first;

	return VidReadGparArray(ctx, Layout, &gparArray, &count) &&
		VidReadSigned(gparArray, 0, VID_SIG_GPAR, &gpar) &&
		VidReadOwnMblock(ctx, gpar, Layout->ObjMblockOffset, &mblock) &&
		VidReadField(mblock, Layout->GuestGpaArrayOffset, &pfns) &&
		VidReadField(pfns, 0, &first);
}

//
// Scan one partition for every moving offset. TRUE when the full-VM chain was found.
//

static BOOLEAN VidDiscoverLayout(PCHAR ctx, PVM_LAYOUT Layout)
{
	PCHAR gparArray;
	ULONG count, k;

	if (VidScanNameOffset(ctx, &Layout->NameOffset, &Layout->PartitionIdOffset)) {
		Layout->ScanFlags |= VID_SCAN_NAME;
	}
	if (VidScanGparHandleOffset(ctx, &Layout->GparHandleOffset, &Layout->GparCountOffset)) {
		Layout->ScanFlags |= VID_SCAN_GPAR;
	}
	if (VidScanMblockArrayOffset(ctx, &Layout->MblockArrayOffset)) {
		Layout->ScanFlags |= VID_SCAN_MBLOCKARRAY;
	}

	//
	// The two inner scans need a GPA range whose memory block is host backed. Not every range is
	// (a small one may hold no pages yet), so take the first range where both succeed.
	//

	if ((Layout->ScanFlags & VID_SCAN_GPAR) && VidReadGparArray(ctx, Layout, &gparArray, &count)) {
		for (k = 0; k < count; k++) {
			PCHAR gpar, mblock;
			ULONG offset;

			if (!VidReadSigned(gparArray, k * sizeof(PVOID), VID_SIG_GPAR, &gpar) ||
				!VidScanObjMblockOffset(ctx, gpar, &offset, &mblock)) {
				continue;
			}
			Layout->ScanFlags |= VID_SCAN_OBJMBLOCK;
			Layout->ObjMblockOffset = offset;
			Layout->SomeGpaOffset = offset + 0x8;
			Layout->VmmMemGpaOffset = offset + 0x10;
			if (VidScanGuestGpaArrayOffset(mblock, &Layout->GuestGpaArrayOffset)) {
				Layout->ScanFlags |= VID_SCAN_GPA_ARRAY;
				break;
			}
		}
	}

	return (Layout->ScanFlags & (VID_SCAN_NAME | VID_SCAN_GPAR | VID_SCAN_OBJMBLOCK | VID_SCAN_GPA_ARRAY)) ==
		(VID_SCAN_NAME | VID_SCAN_GPAR | VID_SCAN_OBJMBLOCK | VID_SCAN_GPA_ARRAY);
}

//
// The 2018 positions, used for a partition whose full-VM chain no scan finds.
//

static VOID VidDefaultLayout(PVM_LAYOUT Layout)
{
	RtlZeroMemory(Layout, sizeof(*Layout));
	Layout->NameOffset = PARTITION_NAME_1803_OFFSET;
	Layout->PartitionIdOffset = PARTITION_ID_1803_OFFSET;
	Layout->GparHandleOffset = 0x1520;
	Layout->GparCountOffset = 0x14;
	Layout->MblockArrayOffset = 0x1218;
	Layout->ObjMblockOffset = 0x170;
	Layout->SomeGpaOffset = 0x178;
	Layout->VmmMemGpaOffset = 0x180;
	Layout->GuestGpaArrayOffset = 0xF0;
}

BOOLEAN VidResolveLayout(PVOID Context, PVM_LAYOUT Layout)
{
	PCHAR ctx = (PCHAR)Context;
	ULONG Signature = 0;
	BOOLEAN Found;

	VidDefaultLayout(Layout);

	if (!VidReadField(ctx, 0, &Signature) || Signature != VID_SIG_PRTN) {
		KDbgPrintString("VidResolveLayout: not a Prtn partition context");
		Layout->Context = Context;
		return FALSE;
	}

	if (InterlockedCompareExchange(&g_LayoutReady, 0, 0) != 0) {
		*Layout = g_DiscoveredLayout;
		Layout->ScanFlags |= VID_SCAN_CACHED;
		Found = TRUE;
	}
	else {
		Found = VidDiscoverLayout(ctx, Layout);
		if (Found && InterlockedCompareExchange(&g_LayoutClaimed, 1, 0) == 0) {
			g_DiscoveredLayout = *Layout;
			InterlockedExchange(&g_LayoutReady, 1);
		}
		if (!Found) {
			ULONG ScanFlags = Layout->ScanFlags;
			VidDefaultLayout(Layout);
			Layout->ScanFlags = ScanFlags;
		}
	}

	Layout->Context = Context;
	Layout->Resolved = TRUE;
	Layout->IsFullVm = Found && VidValidateFullVm(ctx, Layout);
	Layout->UsrVmType = Layout->IsFullVm ? UsrVidVmTypeFullWinSrvVM : UsrVidVmTypeUnknown;
	return TRUE;
}

BOOLEAN VidFindGpar(PVOID Context, PVM_LAYOUT Layout, UINT64 Page, PVID_GPA_RANGE Range)
{
	PCHAR gparArray;
	ULONG count;

	RtlZeroMemory(Range, sizeof(*Range));
	Range->ResumePage = MAXUINT64;

	if (!VidReadGparArray((PCHAR)Context, Layout, &gparArray, &count)) {
		return FALSE;
	}

	while (count-- > 0) {
		PCHAR gpar;
		UINT64 bounds[2];        // first and last page sit side by side

		if (!VidReadSigned(gparArray, count * sizeof(PVOID), VID_SIG_GPAR, &gpar) ||
			!VidReadField(gpar, VID_GPAR_FIRST_PAGE_OFFSET, &bounds)) {
			continue;
		}
		if (Page >= bounds[0] && Page <= bounds[1]) {
			Range->Gpar = gpar;
			Range->FirstPage = bounds[0];
			Range->LastPage = bounds[1];
			Range->ResumePage = bounds[1] == MAXUINT64 ? MAXUINT64 : bounds[1] + 1;
			return TRUE;
		}
		if (bounds[0] > Page && bounds[0] < Range->ResumePage) {
			Range->ResumePage = bounds[0];
		}
	}
	return FALSE;
}

ULONG VidFindBackedRange(PVOID Context, PVM_LAYOUT Layout, UINT64 Page, PVID_GPA_RANGE Range)
{
	if (!VidFindGpar(Context, Layout, Page, Range)) {
		return HVMM_READ_FAIL_NO_GPAR;
	}

	//
	// A descriptor whose start equals its end is a vmwp.exe range, not host backed.
	//

	if (Range->FirstPage == Range->LastPage) {
		return HVMM_READ_FAIL_VMWP_RANGE;
	}
	if (!VidReadOwnMblock(Context, Range->Gpar, Layout->ObjMblockOffset, &Range->Mblock)) {
		return HVMM_READ_FAIL_NO_MBLOCK;
	}
	if (!VidReadField(Range->Mblock, Layout->GuestGpaArrayOffset, &Range->PfnArray) ||
		Range->PfnArray == NULL ||
		((ULONG_PTR)Range->PfnArray & (VID_HOST_PFN_STRIDE - 1)) != 0) {
		return HVMM_READ_FAIL_NO_ARRAY;
	}
	return 0;
}

ULONG VidReadHostFrames(PVID_GPA_RANGE Range, UINT64 Page, ULONG MaxPages, PPFN_NUMBER Frames, PVOID Scratch)
{
	ULONG Done = 0;

	if (Page < Range->FirstPage || Page > Range->LastPage) {
		return 0;
	}
	if (MaxPages > Range->LastPage - Page + 1) {
		MaxPages = (ULONG)(Range->LastPage - Page + 1);
	}

	while (Done < MaxPages) {
		PCHAR Source = Range->PfnArray + VID_HOST_PFN_STRIDE * (Page + Done - Range->FirstPage);
		ULONG Entries = (ULONG)((PAGE_SIZE - ((ULONG_PTR)Source & (PAGE_SIZE - 1))) / VID_HOST_PFN_STRIDE);
		ULONG i;

		//
		// Never cross a page of the array in one copy, so a missing page costs only its entries.
		//

		if (Entries > MaxPages - Done) {
			Entries = MaxPages - Done;
		}
		if (!VidReadKernel(Scratch, Source, (SIZE_T)Entries * VID_HOST_PFN_STRIDE)) {
			return Done;
		}
		for (i = 0; i < Entries; i++) {
			ULONG Frame = *(PULONG)((PCHAR)Scratch + i * VID_HOST_PFN_STRIDE);

			if (Frame == 0 || !MapGuardIsHostRam(Frame)) {
				return Done;
			}
			Frames[Done++] = (PFN_NUMBER)Frame;
		}
	}
	return Done;
}

BOOLEAN VidIsPartitionId(PVOID Context, PVM_LAYOUT Layout, UINT64 PartitionId)
{
	UINT64 Id = 0;

	return PartitionId == 0 ||
		(VidReadField(Context, Layout->PartitionIdOffset, &Id) && Id == PartitionId);
}
