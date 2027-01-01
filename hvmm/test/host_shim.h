#pragma once

// What partition.c needs from the kernel, in user mode, so its walk can be tested without
// loading the driver.

#include <windows.h>

#define PAGE_SIZE 0x1000
typedef ULONG_PTR PFN_NUMBER, *PPFN_NUMBER;

#define PARTITION_NAME_1803_OFFSET 0x78
#define PARTITION_ID_1803_OFFSET 0x278
#define VID_SCAN_NAME        0x01
#define VID_SCAN_GPAR        0x02
#define VID_SCAN_OBJMBLOCK   0x04
#define VID_SCAN_GPA_ARRAY   0x08
#define VID_SCAN_MBLOCKARRAY 0x10
#define VID_SCAN_CACHED      0x20
#define HVMM_READ_FAIL_NO_GPAR      5
#define HVMM_READ_FAIL_VMWP_RANGE   6
#define HVMM_READ_FAIL_NO_MBLOCK    7
#define HVMM_READ_FAIL_NO_ARRAY     8
enum { UsrVidVmTypeUnknown = 0, UsrVidVmTypeFullWinSrvVM = 4 };

#define KDbgPrintString(s) ((void)0)
BOOLEAN MapGuardIsHostRam(ULONG64 Pfn);

#include "../hvmm/partition.h"
