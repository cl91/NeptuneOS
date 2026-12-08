#include "ntcmd.h"

/*
 *****************************************************************************
 * CreateNativeProcess - Create a native process
 * FileName: full path to .exe, in DOS format
 * CmdLine: arguments for process
 *
 * Returns: STATUS_SUCCESS or STATUS_UNSUCCESSFUL
 *****************************************************************************
 */
NTSTATUS CreateNativeProcess(IN PCWSTR FileName, IN PCWSTR CmdLine,
			     OUT PHANDLE hProcess)
{
    UNICODE_STRING NtFileName;
    PCWSTR FilePath;
    NTSTATUS Status;
    UNICODE_STRING ImageName;
    UNICODE_STRING ImagePath;
    UNICODE_STRING CurrentDirectory;
    UNICODE_STRING UnicodeCmdLine;
    PRTL_USER_PROCESS_PARAMETERS ProcessParameters;
    RTL_USER_PROCESS_INFORMATION ProcessInformation = { 0 };
    WCHAR Env[2] = { 0, 0 };
    PKUSER_SHARED_DATA SharedData = (PKUSER_SHARED_DATA)USER_SHARED_DATA;

    *hProcess = NULL;

    RtlDosPathNameToNtPathName_U(FileName, &NtFileName, &FilePath, NULL);

    RtlInitUnicodeString(&ImagePath, NtFileName.Buffer);
    RtlInitUnicodeString(&ImageName, FilePath);
    RtlInitUnicodeString(&CurrentDirectory, SharedData->NtSystemRoot);
    RtlInitUnicodeString(&UnicodeCmdLine, CmdLine);

    Status = RtlCreateProcessParameters(&ProcessParameters, &ImageName, NULL,
					&CurrentDirectory, &UnicodeCmdLine, Env, 0, 0, 0, 0);

    if (!NT_SUCCESS(Status)) {
	RtlCliDisplayString("RtlCreateProcessParameters failed with error 0x%08x\n",
			    Status);
	return STATUS_UNSUCCESSFUL;
    }

    DbgPrint("Launching Process: %wZ, CurrentDirectory=%wZ, CmdLine=%wZ", &ImageName,
	     &CurrentDirectory, &UnicodeCmdLine);
    Status = RtlCreateUserProcess(&ImagePath, OBJ_CASE_INSENSITIVE,
				  ProcessParameters, NULL, NULL, NULL, FALSE,
				  0, 0, &ProcessInformation);

    if (!NT_SUCCESS(Status)) {
	RtlCliDisplayString("RtlCreateUserProcess failed with error 0x%08x\n",
			    Status);
	return STATUS_UNSUCCESSFUL;
    }

    Status = NtResumeThread(ProcessInformation.ThreadHandle, NULL);

    if (!NT_SUCCESS(Status)) {
	RtlCliDisplayString("NtResumeThread failed with error 0x%08x\n", Status);
	return STATUS_UNSUCCESSFUL;
    }
    NtClose(ProcessInformation.ThreadHandle);

    *hProcess = ProcessInformation.ProcessHandle;

    return STATUS_SUCCESS;
}
