// Tests partition.c in user mode against made-up vid.sys structures. Missing kernel pages are
// real missing pages here: a read that does not go through VidReadKernel crashes the test.
// Build and run: run.ps1

#include "host_shim.h"
#include <stdio.h>

static int g_Failed = 0;
#define CHECK(x) do { if (!(x)) { printf("FAILED line %d: %s\n", __LINE__, #x); g_Failed++; } } while (0)

#define RAM_TOP 0x100000
#define NAME 0x88
#define HANDLE_AT 0xEA0
#define MB_AT 0x180
#define PFNS_AT 0xC0

static ULONG g_Reads, g_FreeAt;
static PVOID g_FreePage;

BOOLEAN VidReadKernel(PVOID Dest, const VOID *Source, SIZE_T Size)
{
	SIZE_T Copied = 0;

	if (++g_Reads == g_FreeAt) {
		VirtualFree(g_FreePage, PAGE_SIZE, MEM_DECOMMIT);    // vid.sys frees it under us
	}
	return ReadProcessMemory(GetCurrentProcess(), Source, Dest, Size, &Copied) && Copied == Size;
}

BOOLEAN MapGuardIsHostRam(ULONG64 Pfn)
{
	return Pfn < RAM_TOP && !(Pfn >= 0xC0000 && Pfn < 0xE0000);    // a PCI hole
}

static PCHAR Alloc(SIZE_T Size)
{
	return (PCHAR)VirtualAlloc(NULL, Size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
}

#define PUT(Base, Off, Type, Value) (*(Type *)((Base) + (Off)) = (Value))

typedef struct { PCHAR Ctx, Handle, Array, Mblock[4], Pfns[4], Gpar[4]; } FAKE_VM;

// Ranges: 0 = pages 0..0x9FF, 1 = a vmwp.exe page at 0xA00, 2 = pages 0x1000..0x1FFF.
static FAKE_VM MakeVm(UINT64 Id, ULONG FirstFrame)
{
	static const UINT64 Bounds[3][2] = { { 0, 0x9FF }, { 0xA00, 0xA00 }, { 0x1000, 0x1FFF } };
	FAKE_VM v;
	ULONG i, p;

	v.Ctx = Alloc(0x5000);
	v.Handle = Alloc(PAGE_SIZE);
	v.Array = Alloc(PAGE_SIZE);
	PUT(v.Ctx, 0, ULONG, VID_SIG_PRTN);
	memcpy(v.Ctx + NAME, L"Test", 10);
	PUT(v.Ctx, NAME + 0x200, UINT64, Id);
	PUT(v.Ctx, HANDLE_AT, PCHAR, v.Handle);
	PUT(v.Handle, 0, PCHAR, v.Ctx);
	PUT(v.Handle, 8, PCHAR, v.Array);
	PUT(v.Handle, 0x14, ULONG, 3);
	for (i = 0; i < 3; i++) {
		ULONG Pages = (ULONG)(Bounds[i][1] - Bounds[i][0] + 1);
		v.Gpar[i] = Alloc(PAGE_SIZE);
		v.Mblock[i] = Alloc(PAGE_SIZE);
		v.Pfns[i] = Alloc(Pages * 0x10);
		PUT(v.Array, i * 8, PCHAR, v.Gpar[i]);
		PUT(v.Gpar[i], 0, ULONG, VID_SIG_GPAR);
		PUT(v.Gpar[i], 0x100, UINT64, Bounds[i][0]);
		PUT(v.Gpar[i], 0x108, UINT64, Bounds[i][1]);
		PUT(v.Gpar[i], MB_AT, PCHAR, v.Mblock[i]);
		PUT(v.Mblock[i], 0, ULONG, VID_SIG_MB);
		PUT(v.Mblock[i], 8, PCHAR, v.Ctx);
		PUT(v.Mblock[i], PFNS_AT, PCHAR, v.Pfns[i]);
		for (p = 0; p < Pages; p++) {
			PUT(v.Pfns[i], p * 0x10, ULONG, FirstFrame + i * 0x10000 + p);
		}
	}
	return v;
}

int main(void)
{
	static PFN_NUMBER Frames[0x1000];
	static UCHAR Scratch[PAGE_SIZE];
	FAKE_VM a, b, c;
	VM_LAYOUT l;
	VID_GPA_RANGE r;
	PCHAR NotVm = Alloc(PAGE_SIZE);
	ULONG n;

	// A file that is no partition, and no object at all.
	CHECK(!VidResolveLayout(NotVm, &l) && !l.IsFullVm);
	CHECK(!VidResolveLayout((PVOID)0x10, &l));

	// The first VM: a wild pointer in every slot the scans pass over must not hurt.
	a = MakeVm(5, 0x10000);
	PUT(a.Ctx, 0x808, PCHAR, (PCHAR)0xffffd20ed8418c70);
	PUT(a.Gpar[0], 0x98, PCHAR, (PCHAR)0xffffd20ed8418c70);
	PUT(a.Mblock[0], 0x48, PCHAR, (PCHAR)0xffffd20ed8418c70);
	CHECK(VidResolveLayout(a.Ctx, &l) && l.IsFullVm);
	CHECK(l.NameOffset == NAME && l.GparHandleOffset == HANDLE_AT && l.GparCountOffset == 0x14);
	CHECK(l.ObjMblockOffset == MB_AT && l.GuestGpaArrayOffset == PFNS_AT);
	CHECK(VidIsPartitionId(a.Ctx, &l, 5) && VidIsPartitionId(a.Ctx, &l, 0) && !VidIsPartitionId(a.Ctx, &l, 6));

	// Good reads, clipped to the range and to what was asked.
	CHECK(VidFindBackedRange(a.Ctx, &l, 0x9F0, &r) == 0);
	n = VidReadHostFrames(&r, 0x9F0, 0x800, Frames, Scratch);
	CHECK(n == 0x10 && Frames[0] == 0x109F0 && Frames[0xF] == 0x109FF);
	CHECK(VidFindBackedRange(a.Ctx, &l, 0x1001, &r) == 0);
	n = VidReadHostFrames(&r, 0x1001, 0x800, Frames, Scratch);
	CHECK(n == 0x800 && Frames[0] == 0x30001 && Frames[0x7FF] == 0x30800);
	CHECK(VidReadHostFrames(&r, 0x2000, 1, Frames, Scratch) == 0);

	// Holes say where to go on.
	CHECK(VidFindBackedRange(a.Ctx, &l, 0xA00, &r) == HVMM_READ_FAIL_VMWP_RANGE && r.ResumePage == 0xA01);
	CHECK(VidFindBackedRange(a.Ctx, &l, 0xB00, &r) == HVMM_READ_FAIL_NO_GPAR && r.ResumePage == 0x1000);
	CHECK(VidFindBackedRange(a.Ctx, &l, 0x2000, &r) == HVMM_READ_FAIL_NO_GPAR && r.ResumePage == MAXUINT64);

	// A frame outside host RAM, or none, ends the run.
	PUT(a.Pfns[2], 0x10 * 3, ULONG, 0xC0001);
	PUT(a.Pfns[2], 0x10 * 6, ULONG, 0);
	CHECK(VidFindBackedRange(a.Ctx, &l, 0x1000, &r) == 0);
	CHECK(VidReadHostFrames(&r, 0x1000, 0x100, Frames, Scratch) == 3);
	CHECK(VidReadHostFrames(&r, 0x1004, 0x100, Frames, Scratch) == 2);

	// The crash of 0x50: one page of the host-page array is gone.
	VirtualFree(a.Pfns[2] + PAGE_SIZE, PAGE_SIZE, MEM_DECOMMIT);
	CHECK(VidReadHostFrames(&r, 0x10F0, 0x100, Frames, Scratch) == 0x10);
	CHECK(VidReadHostFrames(&r, 0x1100, 0x100, Frames, Scratch) == 0);
	CHECK(VidReadHostFrames(&r, 0x1200, 0x100, Frames, Scratch) == 0x100);

	// Another VM on the cached offsets: its blocks must be its own.
	b = MakeVm(7, 0x50000);
	CHECK(VidResolveLayout(b.Ctx, &l) && l.IsFullVm && (l.ScanFlags & VID_SCAN_CACHED));
	PUT(b.Gpar[2], MB_AT, PCHAR, a.Mblock[2]);
	CHECK(VidFindBackedRange(b.Ctx, &l, 0x1000, &r) == HVMM_READ_FAIL_NO_MBLOCK && r.ResumePage == 0x2000);
	PUT(b.Gpar[0], MB_AT, PCHAR, a.Mblock[0]);
	CHECK(VidResolveLayout(b.Ctx, &l) && !l.IsFullVm);

	// A VM with no host-page array, as one backed by a process would be.
	c = MakeVm(8, 0x50000);
	PUT(c.Mblock[0], PFNS_AT, PCHAR, NULL);
	CHECK(VidResolveLayout(c.Ctx, &l) && !l.IsFullVm);
	CHECK(VidFindBackedRange(c.Ctx, &l, 0, &r) == HVMM_READ_FAIL_NO_ARRAY);
	PUT(c.Handle, 0x14, ULONG, 0xFFFFFFFF);
	CHECK(VidFindBackedRange(c.Ctx, &l, 0x1000, &r) == HVMM_READ_FAIL_NO_GPAR);

	// Every structure freed at every moment of a walk. Surviving is the test.
	for (n = 0; n < 6; n++) {
		ULONG At;
		for (At = 1; At < 40; At++) {
			FAKE_VM v = MakeVm(9, 0x50000);
			PVOID Pages[6];
			Pages[0] = v.Ctx; Pages[1] = v.Handle; Pages[2] = v.Array;
			Pages[3] = v.Gpar[2]; Pages[4] = v.Mblock[2]; Pages[5] = v.Pfns[2];
			g_FreePage = Pages[n];
			g_Reads = 0;
			g_FreeAt = At;
			if (VidResolveLayout(v.Ctx, &l) && VidFindBackedRange(v.Ctx, &l, 0x1000, &r) == 0) {
				ULONG Got = VidReadHostFrames(&r, 0x1000, 0x1000, Frames, Scratch), k;
				for (k = 0; k < Got; k++) {
					if (Frames[k] != 0x70000 + k) { CHECK(!"a wrong frame"); break; }
				}
			}
			g_FreeAt = 0;
		}
	}

	printf(g_Failed ? "%d checks failed\n" : "all checks passed\n", g_Failed);
	return g_Failed != 0;
}
