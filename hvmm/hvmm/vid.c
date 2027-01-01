#include "hvmm.h"
#include <ntstrsafe.h>

PVOID g_vmmemHandle = NULL;
EPROCESS_INTERNALS EprocessInternalData = { 0 };

//
// The last classic read that failed, for the layout query. Diagnostic only.
//

static HVMM_LAST_READ_FAIL g_LastReadFail = { 0 };

//
// MmCopyMemory answers an error for a kernel address that is not there, where a plain read, or
// one under __try, is a bugcheck.
//

BOOLEAN VidReadKernel(PVOID Dest, const VOID *Source, SIZE_T Size)
{
	MM_COPY_ADDRESS Address;
	SIZE_T Copied = 0;

	if ((ULONG64)Source < 0xffff800000000000ULL || (ULONG64)Source + Size < (ULONG64)Source) {
		return FALSE;
	}
	Address.VirtualAddress = (PVOID)Source;
	return NT_SUCCESS(MmCopyMemory(Dest, Address, Size, MM_COPY_MEMORY_VIRTUAL, &Copied)) && Copied == Size;
}

//
// Copy up to Size bytes, a page of the source at a time, and stop at the first page that is not
// there. Returns how many bytes were copied.
//

static ULONG VidReadKernelPrefix(PCHAR Dest, PCHAR Source, ULONG Size)
{
	ULONG Done = 0;

	while (Done < Size) {
		ULONG Chunk = PAGE_SIZE - (ULONG)(((ULONG_PTR)Source + Done) & (PAGE_SIZE - 1));
		if (Chunk > Size - Done) {
			Chunk = Size - Done;
		}
		if (!VidReadKernel(Dest + Done, Source + Done, Chunk)) {
			break;
		}
		Done += Chunk;
	}
	return Done;
}

//
// The VmType field at its fixed place, which only tells containers apart. 0 when unreadable.
//

static ULONG VidReadVmType(PVM_PROCESS_CONTEXT ctx)
{
	ULONG VmType = VidVmTypeUnknown;

	VidReadField(ctx, FIELD_OFFSET(VM_PROCESS_CONTEXT, VmType), &VmType);
	return VmType;
}

//
// What the last enumeration (VidGetFriendlyPartitionName) saw. The layout query returns it
// when the caller has no partition handle yet, which is the case before SdkSelectPartition.
//

static PARTITION_LAYOUT_QUERY_OUTPUT g_LastEnumLayout = { 0 };

static VOID VidFillLayoutReport(PCHAR ctx, PVM_LAYOUT Layout, PPARTITION_LAYOUT_QUERY_OUTPUT Output)
{
	RtlZeroMemory(Output, sizeof(*Output));
	VidReadField(ctx, 0, &Output->Signature);
	Output->ScanFlags = Layout->ScanFlags;
	Output->IsFullVm = Layout->IsFullVm ? 1 : 0;
	Output->UsrVmType = Layout->UsrVmType;
	Output->NameOffset = Layout->NameOffset;
	Output->PartitionIdOffset = Layout->PartitionIdOffset;
	Output->MblockArrayOffset = Layout->MblockArrayOffset;
	Output->GparHandleOffset = Layout->GparHandleOffset;
	Output->GparCountOffset = Layout->GparCountOffset;
	Output->ObjMblockOffset = Layout->ObjMblockOffset;
	Output->GuestGpaArrayOffset = Layout->GuestGpaArrayOffset;
	VidReadField(ctx, Layout->PartitionIdOffset, &Output->PartitionId);
	Output->ContextBytes = VidReadKernelPrefix((PCHAR)Output->Context, ctx, HVMM_CONTEXT_DUMP_BYTES);
}

//
// Enable vmwp.exe process protection
//

BOOLEAN SearchEprocessOffsets(PEPROCESS eProcess)
{
	
	ULONG i = 0;
	BOOLEAN bResult01 = FALSE, bResult02 = FALSE;
	PULONG pEprocessArea = (PULONG)eProcess;

	if ((EprocessInternalData.EprocessSignaturesOffset != 0) && (EprocessInternalData.EprocessMitigationsOffset != 0))
		return TRUE;

	//
	//Searching signature offset
	//

	for (i = 0x150 / sizeof(ULONG); i < 0x21E; i++)
	{

		if (pEprocessArea[i] == 0x808)
		{
			EprocessInternalData.EprocessSignaturesOffset = i * sizeof(ULONG);
			bResult01 = TRUE;
			break;
		}
	}

	//
	//Searching mitigations offset
	//

	for (i = 0x150 / sizeof(ULONG); i < 0x21E; i++)
	{

		if (pEprocessArea[i] == 0xad31bf)
		{
			EprocessInternalData.EprocessMitigationsOffset = i * sizeof(ULONG);
			bResult02 = TRUE;
			break;
		}
	}
	
	if (!bResult01)
		KDbgPrintString("Error in signatures offset searching");

	if (!bResult02)
		KDbgPrintString("Error in mitigations offset searching");

	return (bResult01 && bResult02);
}


//
// Enable vmwp.exe process protection
//

BOOLEAN VidEnableProcessProtection(PEPROCESS eProcess)
{
	if (!SearchEprocessOffsets(eProcess))
		return FALSE;
	
	PUHALF_PTR dwSignature = (PUHALF_PTR)((PCHAR)eProcess + EprocessInternalData.EprocessSignaturesOffset);
	PUHALF_PTR dwMitigation = (PUHALF_PTR)((PCHAR)eProcess + EprocessInternalData.EprocessMitigationsOffset);

	//PUHALF_PTR dwMitigation = (PUHALF_PTR)((PCHAR)eProcess + 0x820);
	//PUHALF_PTR dwSignature = (PUHALF_PTR)((PCHAR)eProcess + 0x6c8);
	*dwMitigation = EprocessInternalData.VmwpMitigationsOriginal;
	*dwSignature = EprocessInternalData.VmwpSignaturesOriginal;
	return TRUE;
}

//
// Disable vmwp.exe process protection
//


BOOLEAN VidDisableProcessProtection(PEPROCESS eProcess)
{
	if (!SearchEprocessOffsets(eProcess))
		return FALSE;

	PUHALF_PTR dwSignature = (PUHALF_PTR)((PCHAR)eProcess + EprocessInternalData.EprocessSignaturesOffset);
	PUHALF_PTR dwMitigation = (PUHALF_PTR)((PCHAR)eProcess + EprocessInternalData.EprocessMitigationsOffset);

	EprocessInternalData.VmwpMitigationsOriginal = *dwMitigation;
	EprocessInternalData.VmwpSignaturesOriginal = *dwSignature;
	*dwMitigation = 0;
	*dwSignature = 0;
	return TRUE;
}

//
// Usermode wrapper for VidDisableProcessProtection
//

BOOLEAN VidIOCTLDisableProcessProtection(PCHAR pBuffer, ULONG len)
{
	UNREFERENCED_PARAMETER(len);
	ULONG64 ProcessId = *(PULONG64)pBuffer;
	PEPROCESS ProcessHandle = NULL;
	NTSTATUS Status;
	BOOLEAN bResult;

	Status = PsLookupProcessByProcessId((HANDLE)ProcessId, &ProcessHandle);

	if (Status != STATUS_SUCCESS) {
		KDbgLog("Status of PsLookupProcessByProcessId", Status);
		return FALSE;
	}

	bResult = VidDisableProcessProtection(ProcessHandle);

	return bResult;
}

//
// Usermode wrapper for VidEnableProcessProtection
//

BOOLEAN VidIOCTLEnableProcessProtection(PCHAR pBuffer, ULONG len)
{
	UNREFERENCED_PARAMETER(len);
	ULONG64 ProcessId = *(PULONG64)pBuffer;
	PEPROCESS ProcessHandle = NULL;
	NTSTATUS Status;
	BOOLEAN bResult;

	Status = PsLookupProcessByProcessId((HANDLE)ProcessId, &ProcessHandle);

	if (Status != STATUS_SUCCESS) {
		KDbgLog("Status of PsLookupProcessByProcessId", Status);
		return FALSE;
	}

	bResult = VidDisableProcessProtection(ProcessHandle);

	return bResult;
}


//
// Read memory block from Hyper-V container
//

BOOLEAN VidGetContainerMemoryBlock(PVM_PROCESS_CONTEXT pPartitionHandle, PVM_LAYOUT pLayout, PCHAR pBuffer, ULONG len, ULONG64 GPA)
{
	BOOLEAN Ret = FALSE;
	ULONG Done = 0;

	if (g_vmmemHandle == NULL) {
		return FALSE;
	}

	while (Done < len) {
		VID_GPA_RANGE Range;
		ULONG64 Page = GPA + Done / PAGE_SIZE;
		ULONG64 SomeGpa, VmmMemGpa, SourceAddress;
		ULONG Chunk = len - Done < PAGE_SIZE ? len - Done : PAGE_SIZE;

		//
		// SomeGpaOffset / VmmMemGpaOffset are two fields that sit right after the objMBlock
		// pointer inside the GPAR object, so they move with it.
		//

		if (!VidFindGpar(pPartitionHandle, pLayout, Page, &Range) ||
			!VidReadField(Range.Gpar, pLayout->SomeGpaOffset, &SomeGpa) ||
			!VidReadField(Range.Gpar, pLayout->VmmMemGpaOffset, &VmmMemGpa)) {
			return FALSE;
		}
		SourceAddress = (Page - Range.FirstPage - SomeGpa) * PAGE_SIZE + VmmMemGpa;

		__try {
			Ret = NT_SUCCESS(KeReadProcessMemory((PEPROCESS)g_vmmemHandle, (PVOID)SourceAddress, pBuffer + Done, Chunk));
		}
		__except (EXCEPTION_EXECUTE_HANDLER) {
			KDbgLog("   KeReadProcessMemory. Exception", GetExceptionCode());
			Ret = FALSE;
		}
		Done += Chunk;
	}

	return Ret;
}


//
//Read memory block from FULL VM
//

//
// Copy len bytes of guest memory starting at page GPA into pBuffer. Pages are resolved one
// GPA range at a time and every host-backed run inside the block is mapped with a single
// MDL, copied and unmapped, so a block costs a handful of kernel mappings instead of one per
// page. A page the host does not back (a hole between ranges, a vmwp.exe descriptor, a block
// with no host-PFN array, a frame past host RAM) is left zero and the walk goes on, the way
// a physical dump expects. The request fails only when no page of it was backed. The first
// unbacked page is noted for the layout query.
//

#define VID_CLASSIC_RUN_MAX_PAGES (HVMM_MAP_GPA_MAX_LENGTH / PAGE_SIZE)

static BOOLEAN VidCopyHostRun(PPFN_NUMBER Pfns, ULONG Pages, PCHAR Dest)
{
	PMDL pMDL;
	PVOID Source = NULL;
	BOOLEAN Ok = FALSE;

	pMDL = IoAllocateMdl(NULL, Pages * PAGE_SIZE, FALSE, FALSE, NULL);
	if (pMDL == NULL) {
		g_LastReadFail.Step = HVMM_READ_FAIL_MDL;
		return FALSE;
	}
	RtlCopyMemory(MmGetMdlPfnArray(pMDL), Pfns, Pages * sizeof(PFN_NUMBER));
	pMDL->MdlFlags |= MDL_PAGES_LOCKED;

	__try {
		Source = MmMapLockedPagesSpecifyCache(pMDL, KernelMode, MmCached, NULL, FALSE, NormalPagePriority | MdlMappingNoWrite);
		if (Source != NULL) {
			RtlCopyMemory(Dest, Source, Pages * PAGE_SIZE);
			MmUnmapLockedPages(Source, pMDL);
			Ok = TRUE;
		}
		else {
			g_LastReadFail.Step = HVMM_READ_FAIL_MAP;
		}
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		KDbgLog("VidCopyHostRun: copy faulted", GetExceptionCode());
		g_LastReadFail.Step = HVMM_READ_FAIL_EXCEPTION;
	}

	pMDL->MdlFlags &= ~MDL_PAGES_LOCKED;
	IoFreeMdl(pMDL);
	return Ok;
}

BOOLEAN VidGetFullVmMemoryBlock(PVM_PROCESS_CONTEXT pPartitionHandle, PVM_LAYOUT pLayout, PCHAR pBuffer, ULONG len, ULONG64 GPA)
{
	PPFN_NUMBER Pfns;
	PVOID Scratch;
	ULONG64 TotalPages = len / PAGE_SIZE;
	ULONG64 i = 0;
	ULONG Backed = 0, Unbacked = 0;
	BOOLEAN Ok = TRUE;

	if ((len % PAGE_SIZE) != 0) {
		KDbgPrintString("Buffer Length must be paged size alignment");
		g_LastReadFail.Step = HVMM_READ_FAIL_LENGTH;
		return FALSE;
	}

	Pfns = (PPFN_NUMBER)HvmmPoolAlloc(VID_CLASSIC_RUN_MAX_PAGES * sizeof(PFN_NUMBER));
	Scratch = HvmmPoolAlloc(PAGE_SIZE);
	if (Pfns == NULL || Scratch == NULL) {
		HvmmPoolFree(Pfns);
		HvmmPoolFree(Scratch);
		g_LastReadFail.Step = HVMM_READ_FAIL_MDL;
		return FALSE;
	}

	while (i < TotalPages) {
		VID_GPA_RANGE Range;
		ULONG64 Page = GPA + i;
		ULONG64 Next;
		ULONG Run;
		ULONG Step = VidFindBackedRange(pPartitionHandle, pLayout, Page, &Range);

		if (Step == 0) {
			//
			// Copy the backed runs of this range. An entry with no frame is a hole of one page.
			//

			Next = Range.LastPage - GPA;
			Next = Next < TotalPages ? Next + 1 : TotalPages;
			while (i < Next) {
				ULONG Want = Next - i < VID_CLASSIC_RUN_MAX_PAGES ? (ULONG)(Next - i) : (ULONG)VID_CLASSIC_RUN_MAX_PAGES;

				Run = VidReadHostFrames(&Range, GPA + i, Want, Pfns, Scratch);
				if (Run == 0) {
					if (Unbacked++ == 0) {
						g_LastReadFail.Step = HVMM_READ_FAIL_NO_GPAR;
						g_LastReadFail.FailPage = GPA + i;
					}
					i++;
					continue;
				}
				if (!VidCopyHostRun(Pfns, Run, pBuffer + i * PAGE_SIZE)) {
					g_LastReadFail.FailPage = GPA + i;
					Ok = FALSE;
					goto Exit;
				}
				Backed += Run;
				i += Run;
			}
			continue;
		}

		//
		// No host pages here: leave zeros up to the next range.
		//

		if (Unbacked == 0) {
			g_LastReadFail.Step = Step;
			g_LastReadFail.FailPage = Page;
		}
		Next = Range.ResumePage - GPA;
		if (Next > TotalPages) {
			Next = TotalPages;
		}
		Unbacked += (ULONG)(Next - i);
		i = Next;
	}

	g_LastReadFail.Backed = Backed;
	g_LastReadFail.Unbacked = Unbacked;

	if (Backed == 0) {
		if (g_LastReadFail.Step == 0) {
			g_LastReadFail.Step = HVMM_READ_FAIL_ALL_UNBACKED;
		}
		Ok = FALSE;
	}

Exit:
	HvmmPoolFree(Pfns);
	HvmmPoolFree(Scratch);
	return Ok;
}

//
//	Get HANLE of vmmem process, which is child to corresponding vmwp.exe process
//


PVOID VidFindVmmemHandle(PVM_PROCESS_CONTEXT pHandle)
{
	ULONG off;

	//
	// Ends at the first byte of the context that is not there: its size moves with the build.
	//

	for (off = 0x3C00; off < 0x14000; off += sizeof(ULONG)) {
		ULONG Tag;
		PVOID Process;

		if (!VidReadField(pHandle, off, &Tag)) {
			break;
		}
		if (Tag == PRCS_TAG) {
			return VidReadField(pHandle, off + 0x18, &Process) ? Process : NULL;
		}
	}
	return NULL;
}

//
//Read guest VM memory using raw access to unmapped physical memory in host OS
//

BOOLEAN VidInternalReadMemory(PCHAR pBuffer, ULONG len)
{
	GPA_INFO GpaInfo;
	NTSTATUS Status;
	PFILE_OBJECT objVmPartition;
	PVM_PROCESS_CONTEXT pPartitionHandle;
	VM_LAYOUT Layout;
	//PGPAR_ELEMENT pGparElement = NULL;
	UINT64 GPA;
	BOOLEAN Ret = FALSE;

	//ULONG64 SourceAddress;

	//DbgBreakPoint();

	RtlCopyMemory(&GpaInfo, pBuffer, sizeof(GpaInfo));

	GPA = GpaInfo.StartPage / PAGE_SIZE;
	//KDbgLog16("GPA = ", GPA);

	RtlZeroMemory(&g_LastReadFail, sizeof(g_LastReadFail));
	g_LastReadFail.Handle = (UINT64)GpaInfo.PartitionHandle;
	g_LastReadFail.Gpa = GpaInfo.StartPage;
	g_LastReadFail.Length = len;
	RtlCopyMemory(g_LastReadFail.Raw, &GpaInfo, sizeof(GpaInfo));
	if (len >= sizeof(g_LastReadFail.Raw)) {
		RtlCopyMemory(g_LastReadFail.Raw, pBuffer, sizeof(g_LastReadFail.Raw));
	}
	memset(pBuffer, 0, len);

	Status = ObReferenceObjectByHandle(GpaInfo.PartitionHandle,
		READ_CONTROL,
		*IoFileObjectType,
		KernelMode,
		&objVmPartition,
		NULL);

	if (!NT_SUCCESS(Status))
	{
		KDbgLog("VidInternalReadMemory.ObReferenceObjectByHandle failed. Status ", Status);
		KDbgLog16("GpaInfo.PartitionHandle ", (ULONG64)GpaInfo.PartitionHandle);
		g_LastReadFail.Step = HVMM_READ_FAIL_HANDLE;
		return FALSE;
	}

	if (objVmPartition->FsContext == NULL)
	{
		g_LastReadFail.Step = HVMM_READ_FAIL_NO_CONTEXT;
	}

	if (objVmPartition->FsContext != NULL)
	{
		pPartitionHandle = (PVM_PROCESS_CONTEXT)((PCHAR)objVmPartition->FsContext - 1);

		//
		// Work out the partition layout by signature scan. A full VM is host-page backed and
		// takes the MDL-mapping read path; anything else (a container / exo partition) keeps the
		// old vmmem read path, gated on the fixed VmType field as before.
		//

		if (!VidResolveLayout(pPartitionHandle, &Layout))
		{
			g_LastReadFail.Step = HVMM_READ_FAIL_NO_CONTEXT;
		}
		else if (Layout.IsFullVm && !VidIsPartitionId(pPartitionHandle, &Layout, GpaInfo.PartitionId))
		{
			g_LastReadFail.Step = HVMM_READ_FAIL_WRONG_VM;
		}
		else if (Layout.IsFullVm)
		{
			Ret = VidGetFullVmMemoryBlock(pPartitionHandle, &Layout, pBuffer, len, GPA);
		}
		else
		{
			switch (VidReadVmType(pPartitionHandle))
			{
			case VidVmTypeDockerHyperVContainerUserName:
			case VidVmTypeDockerHyperVContainerGUID:
			case VidVmTypeContainer:

				Ret = VidGetContainerMemoryBlock(pPartitionHandle, &Layout, pBuffer, len, GPA);

				break;

			case VidVmTypeFullWin10VM:
			case VidVmTypeFullWinSrvVMSecure:
			case VidVmTypeFullWinSrvVM:

				Ret = VidGetFullVmMemoryBlock(pPartitionHandle, &Layout, pBuffer, len, GPA);
				break;

			default:
				g_LastReadFail.Step = HVMM_READ_FAIL_NOT_FULL_VM;
				break;
			}
		}
	}

	ObDereferenceObject(objVmPartition);
	return Ret;
}


//
// Answer the mapping handshake. Clients send it before any map request, so a map request never
// reaches an hvmm.sys build that gives the same IOCTL code another meaning.
//

BOOLEAN VidQueryMappingSupport(PCHAR pBuffer, ULONG inLen, ULONG outLen, PULONG pBytesReturned)
{
	MAPPING_QUERY_INPUT Input;
	MAPPING_QUERY_OUTPUT Output;

	*pBytesReturned = 0;

	if (inLen != sizeof(MAPPING_QUERY_INPUT) || outLen < sizeof(MAPPING_QUERY_OUTPUT)) {
		return FALSE;
	}

	RtlCopyMemory(&Input, pBuffer, sizeof(Input));
	if (Input.Magic != HVMM_MAPPING_QUERY_MAGIC) {
		return FALSE;
	}

	Output.Signature = HVMM_MAPPING_SIGNATURE;
	Output.Version = HVMM_MAPPING_VERSION;
	Output.MaxMapLength = HVMM_MAP_GPA_MAX_LENGTH;
	RtlCopyMemory(pBuffer, &Output, sizeof(Output));
	*pBytesReturned = sizeof(Output);
	return TRUE;
}

//
// Tear one mapping down and free everything it holds. A user mapping can only be unmapped
// from its own address space, so for a mapping made by another process (the handle was
// inherited or duplicated) attach to that process first. If that process has already
// exited, its address space took the mapping with it and only the MDL is left to free.
// The mapping holds a reference on its owner, so the pointer is never a reused one.
//

VOID VidReleaseGpaMapping(PHVMM_GPA_MAPPING pMapping)
{
	PEPROCESS Owner = pMapping->Process;
	BOOLEAN Attached = FALSE;
	KAPC_STATE ApcState;

	if (Owner != PsGetThreadProcess(PsGetCurrentThread())) {
		if (PsGetProcessExitStatus(Owner) != STATUS_PENDING) {
			Owner = NULL;
		}
		else {
			KeStackAttachProcess(Owner, &ApcState);
			Attached = TRUE;
		}
	}

	if (Owner != NULL) {
		__try { MmUnmapLockedPages(pMapping->UserVa, pMapping->Mdl); } __except (EXCEPTION_EXECUTE_HANDLER) {}
	}
	if (Attached) {
		KeUnstackDetachProcess(&ApcState);
	}

	pMapping->Mdl->MdlFlags &= ~MDL_PAGES_LOCKED;
	IoFreeMdl(pMapping->Mdl);
	if (pMapping->Partition != NULL) {
		ObDereferenceObject(pMapping->Partition);
	}
	if (pMapping->Vmwp != NULL) {
		ObDereferenceObject(pMapping->Vmwp);
	}
	ObDereferenceObject(pMapping->Process);
	HvmmPoolFree(pMapping);
}

//
// Report what the layout scan found for one partition. Diagnostic only: nothing is mapped.
//

BOOLEAN VidQueryPartitionLayout(PCHAR pBuffer, ULONG inLen, ULONG outLen, PULONG pBytesReturned)
{
	PARTITION_LAYOUT_QUERY_INPUT Input;
	PARTITION_LAYOUT_QUERY_OUTPUT Output;
	NTSTATUS Status;
	PFILE_OBJECT objVmPartition = NULL;
	PCHAR ctx;
	VM_LAYOUT Layout;

	*pBytesReturned = 0;

	if (inLen < sizeof(PARTITION_LAYOUT_QUERY_INPUT) || outLen < sizeof(PARTITION_LAYOUT_QUERY_OUTPUT)) {
		return FALSE;
	}

	RtlCopyMemory(&Input, pBuffer, sizeof(Input));
	RtlZeroMemory(&Output, sizeof(Output));

	if (Input.PartitionHandle == NULL) {
		Output = g_LastEnumLayout;
		Output.Source = 1;
		HvmmCopyIoctlStats(Output.IoctlStats, HVMM_IOCTL_STAT_SLOTS);
		Output.LastReadFail = g_LastReadFail;
		RtlCopyMemory(pBuffer, &Output, sizeof(Output));
		*pBytesReturned = sizeof(Output);
		return TRUE;
	}

	Status = ObReferenceObjectByHandle(Input.PartitionHandle,
		READ_CONTROL,
		*IoFileObjectType,
		KernelMode,
		&objVmPartition,
		NULL);

	if (!NT_SUCCESS(Status)) {
		KDbgLog("VidQueryPartitionLayout.ObReferenceObjectByHandle failed. Status ", Status);
		Output.Source = 2;
		Output.PartitionId = (UINT64)(LONG)Status;
		HvmmCopyIoctlStats(Output.IoctlStats, HVMM_IOCTL_STAT_SLOTS);
		Output.LastReadFail = g_LastReadFail;
		RtlCopyMemory(pBuffer, &Output, sizeof(Output));
		*pBytesReturned = sizeof(Output);
		return TRUE;
	}

	if (objVmPartition->FsContext == NULL) {
		ObDereferenceObject(objVmPartition);
		return FALSE;
	}

	ctx = (PCHAR)objVmPartition->FsContext - 1;

	VidResolveLayout((PVM_PROCESS_CONTEXT)ctx, &Layout);
	VidFillLayoutReport(ctx, &Layout, &Output);
	HvmmCopyIoctlStats(Output.IoctlStats, HVMM_IOCTL_STAT_SLOTS);
	Output.LastReadFail = g_LastReadFail;

	ObDereferenceObject(objVmPartition);

	RtlCopyMemory(pBuffer, &Output, sizeof(Output));
	*pBytesReturned = sizeof(Output);
	return TRUE;
}

//
// Map a guest physical range into the calling process, read-only, and keep it mapped.
//
// Resolves each host page frame exactly as VidGetFullVmMemoryBlock does, but builds one
// MDL for the whole range and maps it to UserMode with MmMapLockedPagesSpecifyCache. The
// mapping outlives the IOCTL; reads then cost a pointer dereference in user mode instead of
// a round trip through the kernel. Only full VMs are backed by host pages this way.
//

BOOLEAN VidMapGpaRange(PFILE_OBJECT FileObject, PCHAR pBuffer, ULONG inLen, ULONG outLen, PULONG pBytesReturned)
{
	MAP_GPA_RANGE_INPUT Input;
	MAP_GPA_RANGE_OUTPUT Output;
	NTSTATUS Status;
	PFILE_OBJECT objVmPartition = NULL;
	PVM_PROCESS_CONTEXT pPartitionHandle;
	VM_LAYOUT Layout;
	PHVMM_FILE_CONTEXT pFileContext;
	PHVMM_GPA_MAPPING pMapping = NULL;
	PMDL pMDL = NULL;
	PPFN_NUMBER pPfnArray;
	PVOID Scratch;
	PVOID UserVa = NULL;
	UINT64 GpaStartPage, TotalPages, MappedPages;
	UINT64 MappedBytes;
	KIRQL OldIrql;

	*pBytesReturned = 0;

	if (inLen < sizeof(MAP_GPA_RANGE_INPUT) || outLen < sizeof(MAP_GPA_RANGE_OUTPUT)) {
		return FALSE;
	}

	if (FileObject == NULL || FileObject->FsContext2 == NULL) {
		KDbgPrintString("VidMapGpaRange: no file context");
		return FALSE;
	}
	pFileContext = (PHVMM_FILE_CONTEXT)FileObject->FsContext2;

	RtlCopyMemory(&Input, pBuffer, sizeof(Input));

	if (Input.Length == 0 ||
		(Input.GpaStart & (PAGE_SIZE - 1)) != 0 ||
		(Input.Length & (PAGE_SIZE - 1)) != 0) {
		KDbgPrintString("VidMapGpaRange: range not page aligned");
		return FALSE;
	}

	if (Input.Length > HVMM_MAP_GPA_MAX_LENGTH) {
		Input.Length = HVMM_MAP_GPA_MAX_LENGTH;
	}

	GpaStartPage = Input.GpaStart / PAGE_SIZE;
	TotalPages = Input.Length / PAGE_SIZE;

	//
	// KernelMode on purpose, like every other partition lookup in this driver: hvlib hands
	// over a handle that lives in the VM worker's table, and the PsGetCurrentProcess patch
	// makes that the table the lookup sees. A UserMode lookup answers STATUS_INVALID_HANDLE.
	//

	Status = ObReferenceObjectByHandle(Input.PartitionHandle,
		READ_CONTROL,
		*IoFileObjectType,
		KernelMode,
		&objVmPartition,
		NULL);

	if (!NT_SUCCESS(Status)) {
		KDbgLog("VidMapGpaRange.ObReferenceObjectByHandle failed. Status ", Status);
		return FALSE;
	}

	if (objVmPartition->FsContext == NULL) {
		ObDereferenceObject(objVmPartition);
		return FALSE;
	}

	pPartitionHandle = (PVM_PROCESS_CONTEXT)((PCHAR)objVmPartition->FsContext - 1);

	//
	// Only a full, host-page-backed VM can be mapped this way. The layout resolver decides that
	// from the partition's "Prtn"/"Gpar"/"Mb  " shape (which survives Windows updates), not from
	// the VmType field at a fixed offset (which moves), and hands back the offsets we walk below.
	//

	if (!VidResolveLayout(pPartitionHandle, &Layout) || !Layout.IsFullVm) {
		KDbgPrintString("VidMapGpaRange: partition is not a full VM");
		ObDereferenceObject(objVmPartition);
		return FALSE;
	}

	//
	// One MDL for the full requested range. We fill its PFN array with the host frames of the
	// longest backed prefix, then shrink ByteCount to that prefix before mapping.
	//

	pMDL = IoAllocateMdl(NULL, (ULONG)Input.Length, FALSE, FALSE, NULL);
	if (pMDL == NULL) {
		KDbgPrintString("VidMapGpaRange: IoAllocateMdl failed");
		ObDereferenceObject(objVmPartition);
		return FALSE;
	}
	Scratch = HvmmPoolAlloc(PAGE_SIZE);
	if (Scratch == NULL) {
		IoFreeMdl(pMDL);
		ObDereferenceObject(objVmPartition);
		return FALSE;
	}
	pPfnArray = MmGetMdlPfnArray(pMDL);

	//
	// Ranges that follow each other are joined. The first page with no frame in host RAM ends
	// the prefix, so device memory is never mapped cached.
	//

	MappedPages = 0;
	while (MappedPages < TotalPages) {
		VID_GPA_RANGE Range;
		UINT64 Page = GpaStartPage + MappedPages;
		ULONG Run;

		if (VidFindBackedRange(pPartitionHandle, &Layout, Page, &Range) != 0) {
			break;
		}
		Run = VidReadHostFrames(&Range, Page, (ULONG)(TotalPages - MappedPages), pPfnArray + MappedPages, Scratch);
		MappedPages += Run;
		if (Run == 0 || Page + Run <= Range.LastPage) {
			break;
		}
	}
	HvmmPoolFree(Scratch);

	if (MappedPages == 0) {
		IoFreeMdl(pMDL);
		ObDereferenceObject(objVmPartition);
		return FALSE;
	}

	MappedBytes = MappedPages * PAGE_SIZE;
	pMDL->ByteCount = (ULONG)MappedBytes;
	pMDL->MdlFlags |= MDL_PAGES_LOCKED;

	__try {
		UserVa = MmMapLockedPagesSpecifyCache(pMDL, UserMode, MmCached, NULL, FALSE, NormalPagePriority | MdlMappingNoWrite | MdlMappingNoExecute);
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		KDbgLog("VidMapGpaRange: MmMapLockedPagesSpecifyCache raised", GetExceptionCode());
		UserVa = NULL;
	}

	if (UserVa == NULL) {
		pMDL->MdlFlags &= ~MDL_PAGES_LOCKED;
		IoFreeMdl(pMDL);
		ObDereferenceObject(objVmPartition);
		return FALSE;
	}

	pMapping = (PHVMM_GPA_MAPPING)HvmmPoolAlloc(sizeof(HVMM_GPA_MAPPING));
	if (pMapping == NULL) {
		__try { MmUnmapLockedPages(UserVa, pMDL); } __except (EXCEPTION_EXECUTE_HANDLER) {}
		pMDL->MdlFlags &= ~MDL_PAGES_LOCKED;
		IoFreeMdl(pMDL);
		ObDereferenceObject(objVmPartition);
		return FALSE;
	}

	pMapping->Mdl = pMDL;
	pMapping->UserVa = UserVa;
	pMapping->Process = PsGetThreadProcess(PsGetCurrentThread());
	pMapping->MappedBytes = MappedBytes;
	pMapping->GpaStartPage = GpaStartPage;
	ObReferenceObject(pMapping->Process);

	//
	// The mapping keeps the partition object and the VM worker process it belongs to.
	// MapGuard drops it when that worker exits, and IOCTL_VERIFY_GPA_MAPPINGS re-checks its
	// frames against the partition. Both references are released with the mapping.
	//

	pMapping->Partition = objVmPartition;
	objVmPartition = NULL;
	pMapping->Vmwp = MapGuardFindVmwp(pMapping->Partition);

	KeAcquireSpinLock(&pFileContext->Lock, &OldIrql);
	if (pFileContext->MappingCount >= HVMM_MAX_MAPPINGS_PER_HANDLE) {
		KeReleaseSpinLock(&pFileContext->Lock, OldIrql);
		KDbgPrintString("VidMapGpaRange: too many live mappings on this handle");
		VidReleaseGpaMapping(pMapping);
		return FALSE;
	}
	pFileContext->MappingCount++;
	InsertTailList(&pFileContext->MappingList, &pMapping->Link);
	KeReleaseSpinLock(&pFileContext->Lock, OldIrql);

	Output.UserVa = UserVa;
	Output.MappedBytes = MappedBytes;
	RtlCopyMemory(pBuffer, &Output, sizeof(Output));
	*pBytesReturned = sizeof(Output);

	KDbgLog16("VidMapGpaRange mapped bytes", MappedBytes);

	return TRUE;
}

//
// Unmap one range previously returned by VidMapGpaRange on this handle.
//

BOOLEAN VidUnmapGpaRange(PFILE_OBJECT FileObject, PCHAR pBuffer, ULONG inLen)
{
	UNMAP_GPA_RANGE_INPUT Input;
	PHVMM_FILE_CONTEXT pFileContext;
	PHVMM_GPA_MAPPING pMapping = NULL;
	PHVMM_GPA_MAPPING pFound = NULL;
	PLIST_ENTRY pEntry;
	KIRQL OldIrql;

	if (inLen < sizeof(UNMAP_GPA_RANGE_INPUT)) {
		return FALSE;
	}
	if (FileObject == NULL || FileObject->FsContext2 == NULL) {
		return FALSE;
	}
	pFileContext = (PHVMM_FILE_CONTEXT)FileObject->FsContext2;

	RtlCopyMemory(&Input, pBuffer, sizeof(Input));

	KeAcquireSpinLock(&pFileContext->Lock, &OldIrql);
	for (pEntry = pFileContext->MappingList.Flink;
		pEntry != &pFileContext->MappingList;
		pEntry = pEntry->Flink) {
		pMapping = CONTAINING_RECORD(pEntry, HVMM_GPA_MAPPING, Link);
		if (pMapping->UserVa == Input.UserVa) {
			RemoveEntryList(pEntry);
			pFileContext->MappingCount--;
			pFound = pMapping;
			break;
		}
	}
	KeReleaseSpinLock(&pFileContext->Lock, OldIrql);

	if (pFound == NULL) {
		return FALSE;
	}

	VidReleaseGpaMapping(pFound);
	return TRUE;
}

//
// Unmap every range still live on a handle. Called from IRP_MJ_CLEANUP, which the kernel
// delivers in the owning process context (on an explicit close or on process exit).
//

VOID VidCleanupGpaMappings(PFILE_OBJECT FileObject)
{
	PHVMM_FILE_CONTEXT pFileContext;
	PLIST_ENTRY pEntry;
	KIRQL OldIrql;
	LIST_ENTRY LocalList;

	if (FileObject == NULL || FileObject->FsContext2 == NULL) {
		return;
	}
	pFileContext = (PHVMM_FILE_CONTEXT)FileObject->FsContext2;

	//
	// Detach the whole list under the lock, then unmap outside it: MmUnmapLockedPages runs at
	// PASSIVE_LEVEL and must not be called while holding a spin lock.
	//

	InitializeListHead(&LocalList);

	KeAcquireSpinLock(&pFileContext->Lock, &OldIrql);
	while (!IsListEmpty(&pFileContext->MappingList)) {
		pEntry = RemoveHeadList(&pFileContext->MappingList);
		InsertTailList(&LocalList, pEntry);
	}
	pFileContext->MappingCount = 0;
	KeReleaseSpinLock(&pFileContext->Lock, OldIrql);

	while (!IsListEmpty(&LocalList)) {
		pEntry = RemoveHeadList(&LocalList);
		VidReleaseGpaMapping(CONTAINING_RECORD(pEntry, HVMM_GPA_MAPPING, Link));
	}
}

//
//Get Mblock structure
//

BOOLEAN VidGetMBlockInfo(PCHAR pBuffer, ULONG len)
{
	UNREFERENCED_PARAMETER(len);
	PFILE_OBJECT objVmPartition;
    NTSTATUS Status;
    PPARTITION_INFO pPartitionInfo;
    PVM_PROCESS_CONTEXT pPartitionHandle;
	VM_LAYOUT Layout;
	ULONG64 i, Count, BitMapSize;
	PCHAR objMBlockArray, objMBlock;

    pPartitionInfo = (PPARTITION_INFO)pBuffer;

    Status = ObReferenceObjectByHandle(pPartitionInfo->PartitionHandle,
        READ_CONTROL,
        *IoFileObjectType,
        KernelMode,
        &objVmPartition,
        NULL);

    if (!NT_SUCCESS(Status))
    {
        KDbgLog("VidGetMBlockInfo.ObReferenceObjectByHandle failed. Status ", Status);
        return FALSE;
    }
    if (objVmPartition->FsContext != NULL)
    {
        pPartitionHandle = (PVM_PROCESS_CONTEXT)((PCHAR)objVmPartition->FsContext - 1);

		if (!VidResolveLayout(pPartitionHandle, &Layout) ||
			!VidReadField(pPartitionHandle, Layout.MblockArrayOffset, &objMBlockArray) ||
			!VidReadField(objMBlockArray, 0, &Count)) {
			KDbgPrintString("Something wrong with objMBlockArray offset");
			ObDereferenceObject(objVmPartition);
			return FALSE;
		}

		for (i = 1; i < Count; i++) // start from 2nd element
		{
			if (!VidReadField(objMBlockArray, i * sizeof(PVOID), &objMBlock) ||
				!VidReadField(objMBlock, FIELD_OFFSET(MEMORY_BLOCK, BitMapSize01), &BitMapSize)) {
				break;
			}
			KDbgLog16("MBlock.BitMapSize ", BitMapSize);
		}
    }

	ObDereferenceObject(objVmPartition);
	return FALSE;
}


BOOLEAN VidQueryInformation(PCHAR pBuffer, ULONG len)
{
    PPARTITION_INFO pPartitionInfo;
    BOOLEAN bRet = FALSE;

    pPartitionInfo = (PPARTITION_INFO)pBuffer;

	//DbgBreakPoint();

    switch (pPartitionInfo->VidInformationClass)
    {
    case VidMbBlockInfo:
        {
            bRet = VidGetMBlockInfo(pBuffer, len);
        }
        default:
            break;
    }

    return bRet;
}

//
//Get information about GPAR block
//

BOOLEAN VidGetGparBlockInfoFromGPA(PCHAR pBuffer, ULONG len)
{
	UNREFERENCED_PARAMETER(len);
	NTSTATUS Status;
    PFILE_OBJECT objVmPartition;

	PGPAR_BLOCK_INFO pGparBlockInfo;
    PVM_PROCESS_CONTEXT pPartitionHandle;
    PCHAR pGparBlockHandle, objMBlock;
    VID_GPA_RANGE Range;
    VM_LAYOUT Layout;
    UINT64 GPA;
    BOOLEAN Ret = FALSE;

    UINT32 Index = 0;
    ULONG MbHandle = 0;

    pGparBlockInfo = (PGPAR_BLOCK_INFO)pBuffer;
    GPA = pGparBlockInfo->GPA;

    //KDbgLog16("hPartitionDeviceHandle: ", pGparBlockInfo->PartitionHandle);
    //KDbgLog16("GPA: ", pGparBlockInfo->GPA);
    Status = ObReferenceObjectByHandle(pGparBlockInfo->PartitionHandle,
        READ_CONTROL,
        *IoFileObjectType,
        KernelMode,
        &objVmPartition,
        NULL);

    if (!NT_SUCCESS(Status)) 
    {
        KDbgLog("VidGetMemoryBlockInfoFromGPA.ObReferenceObjectByHandle failed. Status ", Status);
		KDbgLog16("pGparBlockInfo->PartitionHandle ", (ULONG64)pGparBlockInfo->PartitionHandle);
        return FALSE;
    }
    if (objVmPartition->FsContext != NULL)
    {
        pPartitionHandle = (PVM_PROCESS_CONTEXT)((PCHAR)objVmPartition->FsContext - 1);

		//
		// The GPAR handle is only read here for the reported Count.
		//

		if (VidResolveLayout(pPartitionHandle, &Layout) &&
			VidReadField(pPartitionHandle, Layout.GparHandleOffset, &pGparBlockHandle) &&
			VidReadField(pGparBlockHandle, Layout.GparCountOffset, &Index) &&
			VidFindGpar(pPartitionHandle, &Layout, GPA, &Range))
		{
			if (VidReadField(Range.Gpar, Layout.ObjMblockOffset, &objMBlock)) {
				VidReadField(objMBlock, VID_MB_HANDLE_OFFSET, &MbHandle);
			}
			pGparBlockInfo->MemoryBlockPageIndex = GPA - Range.FirstPage;
			pGparBlockInfo->MbHandle = (MB_HANDLE)(ULONG_PTR)MbHandle;
			pGparBlockInfo->Count = Index;
			Ret = TRUE;
		}
    } // end if

	ObDereferenceObject(objVmPartition);
    return Ret;
}

//
// Test HvMapGpaPages hypercall. It maps host pages to guest OS
//

BOOLEAN VidHvMapGpaPages(PCHAR pBuffer, ULONG len)
{
	UNREFERENCED_PARAMETER(len);
	UNREFERENCED_PARAMETER(pBuffer);
	PULONG64 Buffer,ArrayOfBuffers,pUnknownParam01;
	PHYSICAL_ADDRESS paBuffer = {0};
    NTSTATUS Status;
    PUINT32 PageCount = (PUINT32)20;

    Buffer = HvmmPoolAlloc(PAGE_SIZE);
    ArrayOfBuffers = HvmmPoolAlloc(PAGE_SIZE);
    pUnknownParam01 = HvmmPoolAlloc(PAGE_SIZE);

	if (!Buffer || !ArrayOfBuffers || !pUnknownParam01) {
		KDbgPrintString("ExAllocatePoolWithTag failed");
		return FALSE;
	}

    paBuffer = MmGetPhysicalAddress(Buffer);
    paBuffer.QuadPart = paBuffer.QuadPart / PAGE_SIZE;

    memset(Buffer, 0, PAGE_SIZE);
    memset(ArrayOfBuffers, 0, PAGE_SIZE);

    //*(ArrayOfBuffers+1) = (ULONG64)paBuffer.QuadPart;
    *ArrayOfBuffers = (ULONG64)paBuffer.QuadPart;
    //HV_MAP_GPA_READABLE | HV_MAP_GPA_EXECUTABLE

    Status = WinHvMapGpaPages(3, 0x2280, 0x1d, PageCount, ArrayOfBuffers, pUnknownParam01);
    KDbgLog("Status of WinHvMapGpaPages", Status);

    ExFreePoolWithTag(Buffer, 'Hvmm');
    ExFreePoolWithTag(ArrayOfBuffers, 'Hvmm');
    ExFreePoolWithTag(pUnknownParam01, 'Hvmm');

    return TRUE;
}

//
//HvReadGpa hypercall wrapper
//

BOOLEAN VidHvReadGpa(PCHAR pBuffer, ULONG len)
{
    GPA_INFO GpaInfo;
    HV_STATUS Status;
    HV_ACCESS_GPA_CONTROL_FLAGS ControlFlags = { 0 };
    HV_ACCESS_GPA_RESULT AccessResult;
    ULONG64 uBlocks,uRemainBytes,i;

    HV_VP_INDEX VpIndex = 0;

    XMM_ALIGN64 UINT128 MemoryOutput = {0};

    RtlCopyMemory(&GpaInfo,pBuffer,sizeof(GpaInfo));

    //KDbgLog16("GpaInfo.MbpCount", GpaInfo.BytesCount);
    //KDbgLog16("GpaInfo.StartMbp", GpaInfo.StartPage);
    //KDbgLog16("GpaInfo.PartitionId", GpaInfo.PartitionId);

    uBlocks = len / VID_READ_WRITE_GPA_BUFFER_SIZE;
    uRemainBytes = len % VID_READ_WRITE_GPA_BUFFER_SIZE;

    memset(pBuffer, 0, len);

    for (i = 0; i < uBlocks; i++)
    {
        Status = WinHvReadGpa(GpaInfo.PartitionId, VpIndex, GpaInfo.StartPage+i*VID_READ_WRITE_GPA_BUFFER_SIZE, VID_READ_WRITE_GPA_BUFFER_SIZE, ControlFlags, &AccessResult, pBuffer + i * VID_READ_WRITE_GPA_BUFFER_SIZE);

        KDbgLog("Status of WinHvReadGpa", Status);
        KDbgLog("AccessResult", AccessResult.ResultCode);
    }

    //KDbgLog("i = ", i);

    if (uRemainBytes > 0) {
        Status = WinHvReadGpa(GpaInfo.PartitionId, VpIndex, GpaInfo.StartPage + uBlocks * VID_READ_WRITE_GPA_BUFFER_SIZE, (UINT32)uRemainBytes, ControlFlags, &AccessResult, &MemoryOutput);
        RtlCopyMemory(pBuffer + uBlocks * VID_READ_WRITE_GPA_BUFFER_SIZE, &MemoryOutput, uRemainBytes);
        //KDbgLog("Status of WinHvReadGpa", Status);
        //KDbgLog("AccessResult", AccessResult.ResultCode);
    }

  return TRUE;
}

//
//HvWriteGpa hypercall wrapper
//

BOOLEAN VidHvWriteGpa(PCHAR pBuffer, ULONG len)
{
	UNREFERENCED_PARAMETER(len);
	GPA_INFO GpaInfo;
    NTSTATUS Status = 0;
   // PUCHAR pGPABuffer;
    HV_ACCESS_GPA_CONTROL_FLAGS ControlFlags = { 0 };
    HV_ACCESS_GPA_RESULT AccessResult;
    ULONG64 uBlocks, i;
	UINT32 uRemainBytes;
	PCHAR uPosition = NULL;
	ULONG64 PageBoundaryCheckLowerBorder = 0, PageBoundaryCheckHighBorder = 0;
	UINT32 PageBoundaryCheck1WriteBlockSize = 0, PageBoundaryCheck2WriteBlockSize = 0;

    HV_VP_INDEX VpIndex = 0;

	//DbgBreakPoint();

    RtlCopyMemory(&GpaInfo, pBuffer, sizeof(GpaInfo));

    KDbgLog16("GpaInfo.MbpCount", GpaInfo.BytesCount);
    KDbgLog16("GpaInfo.StartMbp", GpaInfo.StartPage);
    KDbgLog16("GpaInfo.PartitionId", GpaInfo.PartitionId);

	//
	//len = size of buffer + struct GpaInfo
	//

	//
	//All memory operations must be page aligned, therefore some additional checks for bage boundaries
	//

    uBlocks = GpaInfo.BytesCount / VID_READ_WRITE_GPA_BUFFER_SIZE;
    uRemainBytes = GpaInfo.BytesCount % VID_READ_WRITE_GPA_BUFFER_SIZE;

    for (i = 0; i < uBlocks; i++)
    {
		uPosition = sizeof(GpaInfo) + (PCHAR)pBuffer + i * VID_READ_WRITE_GPA_BUFFER_SIZE;

		PageBoundaryCheckLowerBorder = (GpaInfo.StartPage + i * VID_READ_WRITE_GPA_BUFFER_SIZE) / PAGE_SIZE;
		PageBoundaryCheckHighBorder = (GpaInfo.StartPage + i * VID_READ_WRITE_GPA_BUFFER_SIZE+ VID_READ_WRITE_GPA_BUFFER_SIZE-1) / PAGE_SIZE;

		if (PageBoundaryCheckLowerBorder == PageBoundaryCheckHighBorder)
		{
			Status = WinHvWriteGpa(GpaInfo.PartitionId, VpIndex, GpaInfo.StartPage + i * VID_READ_WRITE_GPA_BUFFER_SIZE, VID_READ_WRITE_GPA_BUFFER_SIZE, ControlFlags, (PVOID)uPosition, &AccessResult);
		}
		else
		{
			PageBoundaryCheck1WriteBlockSize = (PAGE_SIZE - ((GpaInfo.StartPage + i * VID_READ_WRITE_GPA_BUFFER_SIZE) & 0xFFF));
			PageBoundaryCheck2WriteBlockSize = VID_READ_WRITE_GPA_BUFFER_SIZE - PageBoundaryCheck1WriteBlockSize;

			Status = WinHvWriteGpa(GpaInfo.PartitionId, VpIndex, GpaInfo.StartPage + i * VID_READ_WRITE_GPA_BUFFER_SIZE, PageBoundaryCheck1WriteBlockSize, ControlFlags, (PVOID)uPosition, &AccessResult);
			Status = WinHvWriteGpa(GpaInfo.PartitionId, VpIndex, GpaInfo.StartPage + i * VID_READ_WRITE_GPA_BUFFER_SIZE+ PageBoundaryCheck1WriteBlockSize, PageBoundaryCheck2WriteBlockSize, ControlFlags, (PVOID)((PCHAR)uPosition+PageBoundaryCheck1WriteBlockSize), &AccessResult);
		}

		KDbgLog("Status of WinHvReadGpa", Status);
		KDbgLog("AccessResult", AccessResult.ResultCode);
    }

	KDbgLog("i = ", (ULONG)i);

    if (uRemainBytes > 0) {
		uPosition = sizeof(GpaInfo) + (PCHAR)pBuffer + uBlocks * VID_READ_WRITE_GPA_BUFFER_SIZE;

		PageBoundaryCheckLowerBorder = (GpaInfo.StartPage + uBlocks * VID_READ_WRITE_GPA_BUFFER_SIZE) / PAGE_SIZE;
		PageBoundaryCheckHighBorder = (GpaInfo.StartPage + uBlocks * VID_READ_WRITE_GPA_BUFFER_SIZE + uRemainBytes - 1) / PAGE_SIZE;

		if (PageBoundaryCheckLowerBorder == PageBoundaryCheckHighBorder)
		{
			Status = WinHvWriteGpa(GpaInfo.PartitionId, VpIndex, GpaInfo.StartPage + uBlocks * VID_READ_WRITE_GPA_BUFFER_SIZE, uRemainBytes, ControlFlags, (PVOID)uPosition, &AccessResult);
		}
		else
		{
			PageBoundaryCheck1WriteBlockSize = (PAGE_SIZE - ((GpaInfo.StartPage + uBlocks * VID_READ_WRITE_GPA_BUFFER_SIZE) & 0xFFF));
			PageBoundaryCheck2WriteBlockSize = uRemainBytes - PageBoundaryCheck1WriteBlockSize;

			Status = WinHvWriteGpa(GpaInfo.PartitionId, VpIndex, GpaInfo.StartPage + uBlocks * VID_READ_WRITE_GPA_BUFFER_SIZE, PageBoundaryCheck1WriteBlockSize, ControlFlags, (PVOID)uPosition, &AccessResult);
			Status = WinHvWriteGpa(GpaInfo.PartitionId, VpIndex, GpaInfo.StartPage + uBlocks * VID_READ_WRITE_GPA_BUFFER_SIZE + PageBoundaryCheck1WriteBlockSize, PageBoundaryCheck2WriteBlockSize, ControlFlags, (PVOID)((PCHAR)uPosition + PageBoundaryCheck1WriteBlockSize), &AccessResult);
		}

		KDbgLog("Status of WinHvWriteGpa", Status);
		KDbgLog("AccessResult", AccessResult.ResultCode);
    }

    return TRUE;
}

//
//ReadVpRegisters hypercall implementaion
//

BOOLEAN VidReadVpRegisters(PCHAR pBuffer, ULONG len)
{
	UNREFERENCED_PARAMETER(len);
	PULONG64 pArrayofReg, pArrayofCount, pArrayOfResult;
    NTSTATUS Status = 0;
    PREGISTER_VP_INFO pRegInfo;
    
	pArrayofReg = HvmmPoolAlloc(PAGE_SIZE);
    pArrayofCount = HvmmPoolAlloc(PAGE_SIZE);
    pArrayOfResult = HvmmPoolAlloc(PAGE_SIZE);

	if (!pArrayofReg || !pArrayofCount || !pArrayOfResult) {
		KDbgPrintString("ExAllocatePoolWithTag failed");
		return FALSE;
	}

    pRegInfo = (PREGISTER_VP_INFO)pBuffer;

    memset(pArrayofReg, 0, PAGE_SIZE);
    memset(pArrayofCount, 0, PAGE_SIZE);
    memset(pArrayOfResult, 0, PAGE_SIZE);
        
    *pArrayofReg = (ULONG64)pRegInfo->RegisterCode;
    Status = WinHvGetVpRegisters(pRegInfo->PartitionId, pRegInfo->VpIndex, 0, REGISTER_READ_WRITE_COUNT, pArrayofReg, pArrayofCount, pArrayOfResult);
    KDbgLog("Status of WinHvGetVpRegisters", Status);
    
    RtlCopyMemory(pBuffer, pArrayOfResult, sizeof(HV_REGISTER_VALUE));

    ExFreePoolWithTag(pArrayofReg, 'Hvmm');
    ExFreePoolWithTag(pArrayofCount, 'Hvmm');
    ExFreePoolWithTag(pArrayOfResult, 'Hvmm');

	if (Status != STATUS_SUCCESS) {
		return FALSE;
	}
    
    return TRUE;
}

BOOLEAN VidWriteVpRegisters(PCHAR pBuffer, ULONG len)
{
	UNREFERENCED_PARAMETER(len);

	PULONG64 pArrayofReg, pArrayofValues, pArrayOfResult;
	NTSTATUS Status = 0;
	PREGISTER_VP_INFO pRegInfo;

	//DbgBreakPoint();

	pArrayofReg = HvmmPoolAlloc(PAGE_SIZE);
	pArrayofValues = HvmmPoolAlloc(PAGE_SIZE);
	pArrayOfResult = HvmmPoolAlloc(PAGE_SIZE);

	if (!pArrayofReg || !pArrayofValues || !pArrayOfResult) {
		KDbgPrintString("ExAllocatePoolWithTag failed");
		return FALSE;
	}

	pRegInfo = (PREGISTER_VP_INFO)pBuffer;

	*pArrayofReg = (ULONG64)pRegInfo->RegisterCode;
	*pArrayofValues = (ULONG64)pRegInfo->RegisterValue.Reg64;

    //*pArrayofReg = (ULONG64)HvRegisterExplicitSuspend;
	//*pArrayofValues = 0x1;
	Status = WinHvSetVpRegisters(pRegInfo->PartitionId, pRegInfo->VpIndex, 0, REGISTER_READ_WRITE_COUNT, pArrayofReg, pArrayofValues, pArrayOfResult);

	KDbgLog("Status of WinHvSetVpRegisters", Status);

	ExFreePoolWithTag(pArrayofReg, 'Hvmm');
	ExFreePoolWithTag(pArrayofValues, 'Hvmm');
	ExFreePoolWithTag(pArrayOfResult, 'Hvmm');

	if (Status != STATUS_SUCCESS) {
		return FALSE;
	}
    
    return TRUE;
}

BOOLEAN VidTranslateGvatoGpa(PCHAR pBuffer, ULONG len)
{
    PTRANSLATE_VA_INFO pVaInfo;
    XMM_ALIGN64 HV_GPA_PAGE_NUMBER GpaPage;
    XMM_ALIGN64 HV_TRANSLATE_GVA_RESULT TranslationResult;
    UNREFERENCED_PARAMETER(len);

    pVaInfo = (PTRANSLATE_VA_INFO) pBuffer;

    WinHvTranslateVirtualAddress(pVaInfo->PartitionId, pVaInfo->VpIndex, pVaInfo->ControlFlags, pVaInfo->GvaPage, &TranslationResult, &GpaPage);

    RtlCopyMemory(pBuffer, &GpaPage, sizeof(GpaPage));
    RtlCopyMemory(pBuffer+ sizeof(GpaPage), &TranslationResult, sizeof(TranslationResult));
    
    return TRUE;
}

BOOLEAN VidGetFriendlyPartitionName(PCHAR pBuffer, ULONG len)
{
    NTSTATUS Status;
    PFILE_OBJECT objVmPartition;
    UNICODE_STRING pVmName;
    PVID_VM_INFO pVmInfo;
    PPARTITION_INFO pPartitionInfo;
	PVM_PROCESS_CONTEXT pPartitionHandle = NULL;
	VM_LAYOUT Layout;

    pPartitionInfo = (PPARTITION_INFO)pBuffer;
    EnumActivePartitionID();

    UNREFERENCED_PARAMETER(len);
    //hPartitionDeviceHandle = *(PUINT64)(pBuffer);

    //VidPatchPsGetCurrentProcess(pBuffer);

    KDbgLog16("hPartitionDeviceHandle: ", (ULONG64)pPartitionInfo->PartitionHandle);
    Status = ObReferenceObjectByHandle(pPartitionInfo->PartitionHandle,
        READ_CONTROL,
        *IoFileObjectType,
        KernelMode,
        &objVmPartition,
        NULL);

    if (!NT_SUCCESS(Status)) {
        KDbgLog("VidGetFriendlyPartitionName.ObReferenceObjectByHandle failed. Status ", Status);
        return FALSE;
    }
    if (objVmPartition->FsContext != NULL) {

		KDbgLog16("objVmPartition->FsContext ", (ULONG64)objVmPartition->FsContext);

		pPartitionHandle = (PVM_PROCESS_CONTEXT)((PCHAR)objVmPartition->FsContext - 1);

		//
		// Find where the name and id sit for this vid.sys build, then copy them from there. On a
		// full VM these come from the signature scan; on anything else the resolver leaves the
		// 2018 fallback offsets in place, so the copy still runs (same as before).
		//

		if (!VidResolveLayout(pPartitionHandle, &Layout)) {
			ObDereferenceObject(objVmPartition);
			return FALSE;
		}
		VidFillLayoutReport((PCHAR)pPartitionHandle, &Layout, &g_LastEnumLayout);

		//
		// The reply shares the buffer with the request, and hvlib reads more of it than this
		// driver fills. Clear it all first so nothing from the pool reaches user mode.
		//

		if (len < sizeof(VID_VM_INFO)) {
			KDbgPrintString("VidGetFriendlyPartitionName: output buffer too small");
			ObDereferenceObject(objVmPartition);
			return FALSE;
		}
		RtlZeroMemory(pBuffer, len);

		pVmInfo = (PVID_VM_INFO)pBuffer;

		//
		// The reply starts with the 0x400 bytes that follow the name in the partition
		// context (the name, the id, the binary GUID), copied page by page so a context
		// that ends early cannot fault. Then the fields hvlib reads at fixed places.
		//

		VidReadKernelPrefix(pBuffer, (PCHAR)pPartitionHandle + Layout.NameOffset,
			len < VID_VM_INFO_NAME_WINDOW_BYTES ? len : VID_VM_INFO_NAME_WINDOW_BYTES);

		if (len >= sizeof(VID_VM_INFO)) {
			UCHAR guid[16];

			VidReadField(pPartitionHandle, Layout.PartitionIdOffset, &pVmInfo->PartitionId);

			if (VidReadField(pPartitionHandle, Layout.PartitionIdOffset + sizeof(HV_PARTITION_ID), &guid)) {
				RtlStringCchPrintfW(pVmInfo->VmGuidString, RTL_NUMBER_OF(pVmInfo->VmGuidString),
					L"%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
					*(PULONG)guid, *(PUSHORT)(guid + 4), *(PUSHORT)(guid + 6),
					guid[8], guid[9], guid[10], guid[11], guid[12], guid[13], guid[14], guid[15]);
			}
		}

		if (Layout.IsFullVm)
		{
			//
			// The shape says a full VM. The shape does not distinguish Win10 / Server / Secure
			// here (it defaults to Server), so we report the full-Server type. That is enough for
			// the read gate and matches the released driver.
			//

			KDbgPrintString("Partition is a FULL VM (resolved by signature scan)");
			pVmInfo->VmType = UsrVidVmTypeFullWinSrvVM;
			if (len >= sizeof(VID_VM_INFO)) {
				pVmInfo->FullVmFlag = 1;
			}
		}
		else
		{
			//
			// Not a full VM. Fall back to the fixed VmType field to tell containers apart, and
			// grab the vmmem handle for the ones that read through it, exactly as before.
			//

			switch (VidReadVmType(pPartitionHandle))
			{
			case VidVmTypeContainer:
				KDbgPrintString("Partition is container (WDAG or Windows Sandbox)");
				g_vmmemHandle = VidFindVmmemHandle(pPartitionHandle);
				pVmInfo->VmType = UsrVidVmTypeContainer;
				break;
			case VidVmTypeFullWin10VM:
				KDbgPrintString("Partition is FULL Win10 VM");
				pVmInfo->VmType = UsrVidVmTypeFullWin10VM;
				break;
			case VidVmTypeFullWinSrvVM:
				KDbgPrintString("Partition is FULL WinSrv VM");
				pVmInfo->VmType = UsrVidVmTypeFullWinSrvVM;
				break;
			case VidVmTypeFullWinSrvVMSecure:
				KDbgPrintString("Partition is FULL WinSrv VM with Secure Boot");
				pVmInfo->VmType = UsrVidVmTypeFullWinSrvVMSecure;
				break;
			case VidVmTypeDockerHyperVContainerUserName:
				KDbgPrintString("Docker username partition");
				g_vmmemHandle = VidFindVmmemHandle(pPartitionHandle);
				pVmInfo->VmType = UsrVidVmTypeDockerHyperVContainerUserName;
				break;
			case VidVmTypeDockerHyperVContainerGUID:
				KDbgPrintString("Docker named partition");
				g_vmmemHandle = VidFindVmmemHandle(pPartitionHandle);
				pVmInfo->VmType = UsrVidVmTypeDockerHyperVContainerGUID;
				break;
			case VidVmTypeLinuxContainer:
				KDbgPrintString("Linux container. Nothing to do with WinDBG");
				pVmInfo->VmType = UsrVidVmTypeLinuxContainer;
				break;
			default:
				KDbgPrintString("Partition is unknown type. Next actions are dangerous!");
				break;
			}
		}

        RtlInitUnicodeString(&pVmName, (PWCH)pVmInfo->FriendlyName);
        
        #ifdef DBG_PRINT_STRINGS
			DbgPrintUStringString("Partition friendly name: ", pVmName);
		#endif
        KDbgLog16("Partition ID: ", pVmInfo->PartitionId);

        ObDereferenceObject(objVmPartition);

        return TRUE;
    }

	KDbgPrintString("Object is NULL");
    ObDereferenceObject(objVmPartition);
    return FALSE;
}

SIZE_T EnumActivePartitionID() {
    HV_STATUS hvStatus;
    HV_PARTITION_ID PartID = 0xFF, NextPartID;
    HV_PARTITION_PROPERTY HvProp = 0;
    SIZE_T counter = 1;

    hvStatus = WinHvGetPartitionId(&PartID);
    KDbgLog(" First PartID", (ULONG)PartID);
    hvStatus = WinHvGetPartitionProperty(PartID, HvPartitionPropertyPrivilegeFlags, &HvProp);
   //KDbgLog16(" First HvProp", HvProp);
    hvStatus = WinHvGetNextChildPartition(PartID, HV_PARTITION_ID_INVALID, &NextPartID);
    //KDbgLog(" first WinHvGetNextChildPartition hvstatus", hvStatus);
    KDbgLog16(" First NextPartID", NextPartID);
    while ((NextPartID != HV_PARTITION_ID_INVALID) && (hvStatus == 0)) {
        hvStatus = WinHvGetPartitionProperty(NextPartID, HvPartitionPropertyPrivilegeFlags, &HvProp);
       // KDbgLog16("  HvProp", HvProp);
        hvStatus = WinHvGetNextChildPartition(PartID, NextPartID, &NextPartID);
        //KDbgLog("    WinHvGetNextChildPartition hvstatus", hvStatus);
        KDbgLog16("  NextPartID", NextPartID);
        counter += 1;
    }
    return counter;
}