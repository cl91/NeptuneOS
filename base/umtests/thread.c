#include "umtests.h"

NTSTATUS TestThreadTimes(VOID)
{
    LARGE_INTEGER Before = { 0 };
    KERNEL_USER_TIMES Times;
    KERNEL_USER_TIMES TimesAgain;
    LARGE_INTEGER After = { 0 };

    NTSTATUS Status = NtQuerySystemTime(&Before);
    if (!NT_SUCCESS(Status)) {
	return Status;
    }

    RtlFillMemory(&Times, sizeof(Times), 0xA5);
    ULONG ReturnLength = 0;
    Status = NtQueryInformationThread(NtCurrentThread(), ThreadTimes, &Times,
				      sizeof(Times), &ReturnLength);
    if (!NT_SUCCESS(Status) || ReturnLength != sizeof(Times)) {
	return STATUS_UNSUCCESSFUL;
    }
    if (Times.CreateTime.QuadPart == 0 || Times.CreateTime.QuadPart > Before.QuadPart ||
	Times.ExitTime.QuadPart != 0 || Times.KernelTime.QuadPart != 0 ||
	Times.UserTime.QuadPart != 0) {
	return STATUS_UNSUCCESSFUL;
    }

    RtlFillMemory(&TimesAgain, sizeof(TimesAgain), 0xA5);
    Status = NtQueryInformationThread(NtCurrentThread(), ThreadTimes, &TimesAgain,
				      sizeof(TimesAgain), NULL);
    if (!NT_SUCCESS(Status) ||
	TimesAgain.CreateTime.QuadPart != Times.CreateTime.QuadPart) {
	return STATUS_UNSUCCESSFUL;
    }

    Status = NtQuerySystemTime(&After);
    if (!NT_SUCCESS(Status) || Times.CreateTime.QuadPart > After.QuadPart) {
	return STATUS_UNSUCCESSFUL;
    }
    return STATUS_SUCCESS;
}
