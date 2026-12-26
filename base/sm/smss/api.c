/*
 * PROJECT:     Neptune OS Session Manager
 * FILE:        base/sm/smss/api.c
 * PURPOSE:     Session Manager API LPC port creation and request handling
 */

#include "smss.h"
#include <ntsmmsg.h>
#include <ntsmns.h>

#define SM_API_MESSAGE_HEADER_LENGTH FIELD_OFFSET(SM_API_MSG, u)

static HANDLE SmApiPort;
static LOCAL_HANDLE SmApiCommPort;

static ULONG SmApiGetRequestDataLength(IN ULONG ApiNumber)
{
    switch (ApiNumber) {
    case SmpCreateForeignSessionApi:
    case SmpTerminateForeignSessionApi:
	return 0;
    case SmpSessionCompleteApi:
	return sizeof(SM_SESSION_COMPLETE_MSG);
    case SmpExecPgmApi:
	return sizeof(SM_EXEC_PGM_MSG);
    case SmpLoadDeferedSubsystemApi:
	return sizeof(SM_LOAD_DEFERED_SUBSYSTEM_MSG);
    case SmpStartCsrApi:
	return sizeof(SM_START_CSR_MSG);
    case SmpStopCsrApi:
	return sizeof(SM_STOP_CSR_MSG);
    case SM_API_QUERY_INFORMATION:
	return sizeof(SM_QUERYINFO_MSG);
    default:
	return MAXULONG;
    }
}

static NTSTATUS SmApiDispatch(IN PSM_API_MSG Message)
{
    switch (Message->ApiNumber) {
    case SmpSessionCompleteApi:
	DPRINT("SMSS: Session %u complete with status 0x%08x\n",
	       Message->u.SessionComplete.SessionId,
	       Message->u.SessionComplete.SessionStatus);
	return STATUS_SUCCESS;

    case SmpCreateForeignSessionApi:
    case SmpTerminateForeignSessionApi:
    case SmpExecPgmApi:
    case SmpLoadDeferedSubsystemApi:
    case SmpStartCsrApi:
    case SmpStopCsrApi:
    case SM_API_QUERY_INFORMATION:
	return STATUS_NOT_IMPLEMENTED;

    default:
	return STATUS_ILLEGAL_FUNCTION;
    }
}

static NTSTATUS SmApiValidateRequest(IN PSM_API_MSG Message)
{
    ULONG MessageType = Message->h.Type & ~(LPC_CONTINUATION_REQUIRED |
					    LPC_NO_IMPERSONATE | LPC_LONG_MESSAGE);
    if (MessageType != LPC_REQUEST) {
	return STATUS_INVALID_PARAMETER;
    }

    ULONG DataLength = SmApiGetRequestDataLength(Message->ApiNumber);
    if (DataLength == MAXULONG) {
	return STATUS_ILLEGAL_FUNCTION;
    }
    if (Message->h.TotalLength != SM_API_MESSAGE_HEADER_LENGTH + DataLength) {
	return STATUS_INFO_LENGTH_MISMATCH;
    }
    return STATUS_SUCCESS;
}

static NTAPI ULONG SmApiRequestThread(IN PVOID Parameter)
{
    UNREFERENCED_PARAMETER(Parameter);

    SM_API_MSG Message = {};
    SM_API_MSG Reply = {};
    ULONG_PTR PortContext = 0;
    NTSTATUS Status = NtReceivePort(SmApiCommPort, &PortContext, &Message.h,
				    sizeof(Message), NULL);
    while (NT_SUCCESS(Status)) {
	Status = SmApiValidateRequest(&Message);
	if (NT_SUCCESS(Status)) {
	    Status = SmApiDispatch(&Message);
	    Reply = Message;
	} else {
	    RtlZeroMemory(&Reply, sizeof(Reply));
	}

	Reply.h.Type = LPC_REPLY;
	Reply.h.TotalLength = NT_SUCCESS(Status) ? Message.h.TotalLength :
						   SM_API_MESSAGE_HEADER_LENGTH;
	Reply.ReturnValue = Status;

	Status = NtReplyWaitReceivePort(SmApiCommPort, &Reply.h, &PortContext, &Message.h,
					sizeof(Message), NULL);
    }

    DPRINT("SMSS: API request thread failed with status 0x%08x\n", Status);
    NtTerminateThread(NtCurrentThread(), Status);
    return Status;
}

static NTAPI ULONG SmApiListenThread(IN PVOID Parameter)
{
    UNREFERENCED_PARAMETER(Parameter);

    for (;;) {
	CLIENT_ID ClientId = {};
	ULONG MessageId = 0;
	union {
	    PORT_MESSAGE Message;
	    UCHAR Buffer[LPC_MAX_MESSAGE_LENGTH];
	} ListenMessage = {};
	ListenMessage.Message.TotalLength = sizeof(ListenMessage);
	NTSTATUS Status = NtListenPort(SmApiPort, &ClientId, &MessageId,
				       &ListenMessage.Message);
	if (!NT_SUCCESS(Status)) {
	    DPRINT("SMSS: NtListenPort failed with status 0x%08x\n", Status);
	    NtTerminateThread(NtCurrentThread(), Status);
	    return Status;
	}
	ULONG MessageType = ListenMessage.Message.Type &
	    ~(LPC_CONTINUATION_REQUIRED | LPC_NO_IMPERSONATE | LPC_LONG_MESSAGE);
	if (MessageType == LPC_PORT_CLOSED || MessageType == LPC_CLIENT_DIED) {
	    DPRINT("SMSS: Client %p.%p disconnected from SmApiPort\n",
		   ClientId.UniqueProcess, ClientId.UniqueThread);
	    continue;
	}
	if (MessageType != LPC_CONNECTION_REQUEST) {
	    DPRINT("SMSS: Unexpected message type 0x%x on SmApiPort\n", MessageType);
	    continue;
	}

	Status = NtAcceptPort(NULL, SmApiPort, (ULONG_PTR)ClientId.UniqueThread,
			      &ClientId, TRUE, NULL, NULL, NULL);
	if (Status == STATUS_INVALID_CID) {
	    continue;
	}
	if (!NT_SUCCESS(Status)) {
	    DPRINT("SMSS: NtAcceptPort failed with status 0x%08x\n", Status);
	    NtTerminateThread(NtCurrentThread(), Status);
	    return Status;
	}

	DPRINT("SMSS: Client %p.%p connected to SmApiPort\n", ClientId.UniqueProcess,
	       ClientId.UniqueThread);
    }
}

NTSTATUS SmApiPortInitialize(VOID)
{
    if (SmApiPort) {
	return STATUS_SUCCESS;
    }

    UNICODE_STRING PortName = RTL_CONSTANT_STRING(SM_API_PORT_NAME);
    OBJECT_ATTRIBUTES ObjectAttributes;
    InitializeObjectAttributes(&ObjectAttributes, &PortName, 0, NULL, NULL);

    SECURITY_QUALITY_OF_SERVICE SecurityQos = {
	.Length = sizeof(SecurityQos),
	.ImpersonationLevel = SecurityImpersonation,
	.ContextTrackingMode = SECURITY_DYNAMIC_TRACKING
    };

    HANDLE PortHandle = NULL;
    LOCAL_HANDLE CommPortHandle = 0;
    NTSTATUS Status = NtCreatePort(&PortHandle, &CommPortHandle, &ObjectAttributes,
				   sizeof(SM_API_MSG), &SecurityQos);
    if (!NT_SUCCESS(Status)) {
	return Status;
    }
    SmApiPort = PortHandle;
    SmApiCommPort = CommPortHandle;

    HANDLE ListenThread = NULL;
    HANDLE RequestThread = NULL;
    Status = RtlCreateUserThread(NtCurrentProcess(), NULL, TRUE, 0, 0, 0,
				 SmApiListenThread, NULL, &ListenThread, NULL);
    if (!NT_SUCCESS(Status)) {
	goto Fail;
    }
    Status = RtlCreateUserThread(NtCurrentProcess(), NULL, TRUE, 0, 0, 0,
				 SmApiRequestThread, NULL, &RequestThread, NULL);
    if (!NT_SUCCESS(Status)) {
	NtTerminateThread(ListenThread, Status);
	goto Fail;
    }

    Status = NtResumeThread(ListenThread, NULL);
    if (!NT_SUCCESS(Status)) {
	NtTerminateThread(ListenThread, Status);
	NtTerminateThread(RequestThread, Status);
	goto Fail;
    }
    Status = NtResumeThread(RequestThread, NULL);
    if (!NT_SUCCESS(Status)) {
	NtTerminateThread(ListenThread, Status);
	NtTerminateThread(RequestThread, Status);
	goto Fail;
    }

    NtClose(ListenThread);
    NtClose(RequestThread);
    return STATUS_SUCCESS;

Fail:
    if (ListenThread) {
	NtClose(ListenThread);
    }
    if (RequestThread) {
	NtClose(RequestThread);
    }
    SmApiPort = NULL;
    SmApiCommPort = 0;
    NtClose(PortHandle);
    return Status;
}
