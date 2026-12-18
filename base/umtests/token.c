#include "umtests.h"

NTSTATUS TestTokenOpen(VOID)
{
    HANDLE Token = (HANDLE)(ULONG_PTR)0xdeadbeef;
    NTSTATUS Status = NtOpenProcessToken(NtCurrentProcess(), READ_CONTROL | TOKEN_QUERY,
					 &Token);
    if (!NT_SUCCESS(Status) || Token == NULL || Token == (HANDLE)(ULONG_PTR)0xdeadbeef) {
	return STATUS_UNSUCCESSFUL;
    }
    Status = NtClose(Token);
    if (!NT_SUCCESS(Status)) {
	return Status;
    }

    Token = (HANDLE)(ULONG_PTR)0xdeadbeef;
    Status = NtOpenProcessTokenEx(NtCurrentProcess(), TOKEN_QUERY,
				  OBJ_INHERIT | OBJ_KERNEL_HANDLE, &Token);
    if (!NT_SUCCESS(Status) || Token == NULL || Token == (HANDLE)(ULONG_PTR)0xdeadbeef) {
	return STATUS_UNSUCCESSFUL;
    }
    Status = NtClose(Token);
    if (!NT_SUCCESS(Status)) {
	return Status;
    }

    Token = (HANDLE)(ULONG_PTR)0xdeadbeef;
    Status = NtOpenProcessTokenEx(NtCurrentProcess(), TOKEN_QUERY, OBJ_CASE_INSENSITIVE,
				  &Token);
    if (Status != STATUS_INVALID_PARAMETER || Token != (HANDLE)(ULONG_PTR)0xdeadbeef) {
	return STATUS_UNSUCCESSFUL;
    }

    Token = (HANDLE)(ULONG_PTR)0xdeadbeef;
    Status = NtOpenProcessToken(NtCurrentProcess(), GENERIC_READ, &Token);
    if (!NT_SUCCESS(Status) || Token == NULL) {
	return STATUS_UNSUCCESSFUL;
    }
    Status = NtClose(Token);
    if (!NT_SUCCESS(Status)) {
	return Status;
    }

    Token = (HANDLE)(ULONG_PTR)0xdeadbeef;
    Status = NtOpenProcessToken(NtCurrentProcess(), SYNCHRONIZE, &Token);
    if (Status != STATUS_ACCESS_DENIED || Token != (HANDLE)(ULONG_PTR)0xdeadbeef) {
	return STATUS_UNSUCCESSFUL;
    }

    Token = (HANDLE)(ULONG_PTR)0xdeadbeef;
    Status = NtOpenThreadToken(NtCurrentThread(), TOKEN_QUERY, FALSE, &Token);
    if (Status != STATUS_NO_TOKEN || Token != (HANDLE)(ULONG_PTR)0xdeadbeef) {
	return STATUS_UNSUCCESSFUL;
    }

    Token = (HANDLE)(ULONG_PTR)0xdeadbeef;
    Status = NtOpenThreadTokenEx(NtCurrentThread(), TOKEN_QUERY, TRUE, OBJ_KERNEL_HANDLE,
				 &Token);
    if (Status != STATUS_NO_TOKEN || Token != (HANDLE)(ULONG_PTR)0xdeadbeef) {
	return STATUS_UNSUCCESSFUL;
    }

    Status = NtOpenProcessToken(NtCurrentThread(), TOKEN_QUERY, &Token);
    if (NT_SUCCESS(Status)) {
	return STATUS_UNSUCCESSFUL;
    }

    return STATUS_SUCCESS;
}
