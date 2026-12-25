#include "umtests.h"

VOID BenchmarkDisk(IN ULONG DiskNumber)
{
    CHAR Path[512] = {};
    snprintf(Path, sizeof(Path), "\\Device\\Harddisk%d\\DR0", DiskNumber);
    VgaPrint("Benchmarking disk %s:\n", Path);
    DiskBench(Path, TRUE);
}

VOID BenchmarkVolume(IN UCHAR DriveLetter)
{
    VgaPrint("Benchmarking drive %c:\n", DriveLetter);
    if (DriveLetter < 'A' || DriveLetter > 'Z') {
       VgaPrint("Invalid drive letter 0x%x\n", DriveLetter);
       assert(FALSE);
       return;
    }
    CHAR Buffer[128] = {};
    snprintf(Buffer, sizeof(Buffer), "\\??\\%c:", DriveLetter);
    DiskBench(Buffer, FALSE);
}

NTAPI VOID NtProcessStartup(PPEB Peb)
{
    NTSTATUS Status = TestBootModules();
    VgaPrint("BootModules read-only test: %s\n",
	     NT_SUCCESS(Status) ? "PASS" : "FAIL");

    Status = TestNullDriver();
    VgaPrint("Null driver test: %s\n",
	     NT_SUCCESS(Status) ? "PASS" : "FAIL");

    Status = TestTokenOpen();
    VgaPrint("Token open test: %s\n",
	     NT_SUCCESS(Status) ? "PASS" : "FAIL");

    Status = TestTokenQuery();
    VgaPrint("Token query test: %s\n",
	     NT_SUCCESS(Status) ? "PASS" : "FAIL");

    Status = TestTokenAdjustPrivileges();
    VgaPrint("Token adjust privileges test: %s\n",
	     NT_SUCCESS(Status) ? "PASS" : "FAIL");

    Status = TestTokenDuplicate();
    VgaPrint("Token duplicate test: %s\n",
	     NT_SUCCESS(Status) ? "PASS" : "FAIL");

    Status = TestTokenImpersonateThread();
    VgaPrint("Token impersonate thread test: %s\n",
	     NT_SUCCESS(Status) ? "PASS" : "FAIL");

    Status = TestThreadTimes();
    VgaPrint("Thread times test: %s\n",
	     NT_SUCCESS(Status) ? "PASS" : "FAIL");

    Status = TestSecurityObject();
    VgaPrint("Security object test: %s\n",
	     NT_SUCCESS(Status) ? "PASS" : "FAIL");

    TestBeepDriver(440, 1000);
    TestMemDriver();
    TestEthernetDriver();
    BenchmarkDisk(0);
    BenchmarkVolume('C');
}
