#pragma once

//
// partition.c: the only code that reads vid.sys's partition structures.
//
// vid.sys owns them and takes none of our locks: a memory block or its host-page array can be
// freed while we look at it. A fault on an absent kernel page is a bugcheck that __try does not
// catch, and MmIsAddressValid only says the page was there a moment ago. So every read goes
// through VidReadKernel, which answers FALSE instead of faulting.
//

//
// Copy Size bytes from a kernel address. Dest must be non-paged. IRQL <= APC_LEVEL.
// FALSE when any byte could not be read; Dest is then undefined.
//
BOOLEAN VidReadKernel(PVOID Dest, const VOID *Source, SIZE_T Size);

#define VidReadField(Base, Offset, pValue) \
	VidReadKernel((pValue), (const CHAR *)(Base) + (Offset), sizeof(*(pValue)))

//
// Signatures of the vid.sys structures: the first 4 bytes of each, little endian. They do not
// move between Windows builds, so they are the anchor the moving offsets are found by.
//   "Prtn" = partition context, "Gpar" = one GPA range, "Mb  " = one memory block.
//
#define VID_SIG_PRTN 0x6e747250UL
#define VID_SIG_GPAR 0x72617047UL
#define VID_SIG_MB   0x2020624dUL

//
// Fields that sit at the same place on every build checked so far.
//
#define VID_GPAR_FIRST_PAGE_OFFSET   0x100
#define VID_GPAR_LAST_PAGE_OFFSET    0x108
#define VID_MB_PARTITION_OFFSET      0x8     // the "Prtn" context that owns the block
#define VID_MB_HANDLE_OFFSET         0x18
#define VID_HANDLE_GPAR_ARRAY_OFFSET 0x8
#define VID_HOST_PFN_STRIDE          0x10    // one host-page array entry; the PFN is its first ULONG

#define VID_MAX_GPAR_COUNT           0x10000 // more than this is a count we misread

//
// Where every moving field of one partition sits, discovered at run time.
//
// vid.sys is recompiled by Windows updates and every offset below moves with it, so each
// structure is scanned for its signature. The offsets are the same for every partition on one
// host, so they are found once and cached; IsFullVm is re-checked per partition.
//
// Displacements are bytes: Name/PartitionId/MblockArray/GparHandle are into the "Prtn"
// context; ObjMblock/SomeGpa/VmmMemGpa are into a "Gpar" object; GuestGpaArray is into a
// "Mb  " block; GparCount is into the GPAR_BLOCK_HANDLE.
//
typedef struct _VM_LAYOUT {
	PVOID   Context;             // partition context these offsets were validated against (cache key)
	BOOLEAN Resolved;            // context is a "Prtn" partition and all required offsets are known
	BOOLEAN IsFullVm;            // shape is a full, host-page-backed VM (not a container / exo partition)
	ULONG   ScanFlags;           // VID_SCAN_* bits: which scans found their field
	ULONG   UsrVmType;           // USR_VM_TYPE reported to user mode (see enum), derived from the shape
	ULONG   NameOffset;          // FriendlyName (inline UTF-16) inside the context
	ULONG   PartitionIdOffset;   // HV_PARTITION_ID inside the context (= NameOffset + 0x200)
	ULONG   MblockArrayOffset;   // MEMORY_BLOCK_ARRAY pointer inside the context
	ULONG   GparHandleOffset;    // GPAR_BLOCK_HANDLE pointer inside the context
	ULONG   GparCountOffset;     // CountInGparArray inside the GPAR_BLOCK_HANDLE (0x14 for "Prtn", else 0x18)
	ULONG   ObjMblockOffset;     // MEMORY_BLOCK pointer inside a GPAR_OBJECT
	ULONG   SomeGpaOffset;       // ULONG64 inside a GPAR_OBJECT (= ObjMblockOffset + 0x8), used by containers
	ULONG   VmmMemGpaOffset;     // ULONG64 inside a GPAR_OBJECT (= ObjMblockOffset + 0x10), used by containers
	ULONG   GuestGpaArrayOffset; // host-PFN array pointer inside a MEMORY_BLOCK
} VM_LAYOUT, *PVM_LAYOUT;

//
// One GPA range, copied out of vid.sys.
//
typedef struct _VID_GPA_RANGE {
	PCHAR   Gpar;                // the "Gpar" object, for the callers that read more of it
	PCHAR   Mblock;              // its "Mb  " block
	PCHAR   PfnArray;            // host-page array of the block
	UINT64  FirstPage;
	UINT64  LastPage;
	UINT64  ResumePage;          // on failure: the next page worth asking for (> the page asked)
} VID_GPA_RANGE, *PVID_GPA_RANGE;

//
// Find the offsets for a partition. FALSE: this is not a partition context, touch nothing.
// TRUE with IsFullVm FALSE: a partition, but not one backed by host pages.
//
BOOLEAN VidResolveLayout(PVOID Context, PVM_LAYOUT Layout);

//
// The "Gpar" object that holds a guest page: fills Gpar, FirstPage, LastPage. FALSE fills
// ResumePage with the start of the next range (MAXUINT64 when there is none).
//
BOOLEAN VidFindGpar(PVOID Context, PVM_LAYOUT Layout, UINT64 Page, PVID_GPA_RANGE Range);

//
// The host-backed range that holds a guest page. Returns 0, or the HVMM_READ_FAIL_* step that
// stopped it, with ResumePage set. The memory block must belong to this partition.
//
ULONG VidFindBackedRange(PVOID Context, PVM_LAYOUT Layout, UINT64 Page, PVID_GPA_RANGE Range);

//
// Host frames of consecutive guest pages from Page on, never past Range->LastPage or MaxPages.
// Stops at the first page with no frame in host RAM, or whose entry cannot be read. Returns
// how many frames it wrote. Scratch is PAGE_SIZE bytes of non-paged memory.
//
ULONG VidReadHostFrames(PVID_GPA_RANGE Range, UINT64 Page, ULONG MaxPages, PPFN_NUMBER Frames, PVOID Scratch);

//
// FALSE when the caller named a partition id and this context carries another one.
//
BOOLEAN VidIsPartitionId(PVOID Context, PVM_LAYOUT Layout, UINT64 PartitionId);
