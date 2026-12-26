/*
 * PROJECT:     ReactOS Client/Server Runtime SubSystem
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     CSR Client Library - CSR connection and calling
 * COPYRIGHT:   Copyright 2005-2013 Alex Ionescu <alex@relsoft.net>
 *              Copyright 2012-2022 Hermès Bélusca-Maïto
 * <hermes.belusca-maito@reactos.org>
 */

/* INCLUDES *******************************************************************/

#include "csrlib.h"

/* GLOBALS ********************************************************************/

HANDLE CsrProcessId;
HANDLE CsrPortHeap;
LOCAL_HANDLE CsrCommPort;

static HANDLE CsrApiPort;
static ULONG_PTR CsrPortMemoryDelta;

/* FUNCTIONS ******************************************************************/

static NTSTATUS CsrpConnectToServer(_In_ PCWSTR ObjectDirectory)
{
    NTSTATUS Status;
    SIZE_T PortNameLength;
    UNICODE_STRING PortName = {};
    LARGE_INTEGER CsrSectionViewSize;
    HANDLE CsrSectionHandle;
    PORT_VIEW LpcWrite;
    REMOTE_PORT_VIEW LpcRead;
    SECURITY_QUALITY_OF_SERVICE SecurityQos;
    SID_IDENTIFIER_AUTHORITY NtSidAuthority = { SECURITY_NT_AUTHORITY };
    PSID SystemSid = NULL;
    CSR_API_CONNECTINFO ConnectionInfo = {};

    DPRINT("%s(%S)\n", __FUNCTION__, ObjectDirectory);

    /* Calculate the total port name size */
    PortNameLength = ((wcslen(ObjectDirectory) + 1) * sizeof(WCHAR)) +
		     sizeof(CSR_PORT_NAME);
    if (PortNameLength > UNICODE_STRING_MAX_BYTES) {
	DPRINT1("PortNameLength too big: %Iu\n", PortNameLength);
	return STATUS_NAME_TOO_LONG;
    }

    /* Set the port name */
    PortName.Length = 0;
    PortName.MaximumLength = (USHORT)PortNameLength;

    /* Allocate a buffer for it */
    PortName.Buffer = RtlAllocateHeap(RtlGetProcessHeap(), HEAP_ZERO_MEMORY,
				      PortNameLength);
    if (PortName.Buffer == NULL) {
	return STATUS_INSUFFICIENT_RESOURCES;
    }

    /* Create the name */
    RtlAppendUnicodeToString(&PortName, ObjectDirectory);
    RtlAppendUnicodeToString(&PortName, L"\\");
    RtlAppendUnicodeToString(&PortName, CSR_PORT_NAME);

    /* Open the specified LPC port */
    OBJECT_ATTRIBUTES PortObjAttr;
    InitializeObjectAttributes(&PortObjAttr, &PortName, 0, NULL, NULL);
    Status = NtOpenPort(&CsrApiPort, &PortObjAttr, PORT_ALL_ACCESS);
    RtlFreeHeap(RtlGetProcessHeap(), 0, PortName.Buffer);
    PortName.Buffer = NULL;
    if (!NT_SUCCESS(Status)) {
	DPRINT1("Failure opening port, status 0x%x\n", Status);
	goto Err;
    }

    /* Create a section for the port memory */
    CsrSectionViewSize.QuadPart = CSR_CSRSS_SECTION_SIZE;
    Status = NtCreateSection(&CsrSectionHandle, SECTION_ALL_ACCESS, NULL,
			     &CsrSectionViewSize, PAGE_READWRITE, SEC_RESERVE, NULL);
    if (!NT_SUCCESS(Status)) {
	DPRINT1("Failure allocating CSR Section, status 0x%x\n", Status);
	goto Err;
    }

    /* Set up the port view structures to match them with the section */
    LpcWrite.SectionHandle = CsrSectionHandle;
    LpcWrite.SectionOffset = 0;
    LpcWrite.ViewSize = CsrSectionViewSize.LowPart;
    LpcWrite.ViewBase = 0;
    LpcWrite.ViewRemoteBase = 0;
    LpcRead.ViewSize = 0;
    LpcRead.ViewBase = 0;

    /* Setup the QoS */
    SecurityQos.ImpersonationLevel = SecurityImpersonation;
    SecurityQos.ContextTrackingMode = SECURITY_DYNAMIC_TRACKING;
    SecurityQos.EffectiveOnly = TRUE;

    /* Setup the connection info */
    ConnectionInfo.Header.Type = LPC_CONNECTION_REQUEST;
    ConnectionInfo.Header.TotalLength = sizeof(ConnectionInfo);
    ConnectionInfo.DebugFlags = 0;

    /* Create a SID for us */
    Status = RtlAllocateAndInitializeSid(&NtSidAuthority, 1, SECURITY_LOCAL_SYSTEM_RID, 0,
					 0, 0, 0, 0, 0, 0, &SystemSid);
    if (!NT_SUCCESS(Status)) {
	/* Failure */
	DPRINT1("Couldn't allocate SID\n");
	NtClose(CsrSectionHandle);
	goto Err;
    }

    /* Connect to the port */
    Status = NtConnectPort(CsrApiPort, &SecurityQos, &CsrCommPort, NULL, &LpcWrite,
			   SystemSid, &LpcRead, NULL, &ConnectionInfo.Header);
    RtlFreeSid(SystemSid);
    NtClose(CsrSectionHandle);
    if (!NT_SUCCESS(Status)) {
	/* Failure */
	DPRINT1("Couldn't connect to CSR port\n");
	goto Err;
    }

    /* Save the delta between the sections, for capture usage later */
    CsrPortMemoryDelta = (ULONG_PTR)LpcWrite.ViewRemoteBase - (ULONG_PTR)LpcWrite.ViewBase;

    /* Save the Process */
    CsrProcessId = ConnectionInfo.ServerProcessId;

    /* Save CSR Section data */
    NtCurrentPeb()->ReadOnlySharedMemoryBase = ConnectionInfo.SharedSectionBase;
    NtCurrentPeb()->ReadOnlyStaticServerData = ConnectionInfo.SharedStaticServerData;

    /* Create the port heap */
    CsrPortHeap = RtlCreateHeap(0, LpcWrite.ViewBase, LpcWrite.ViewSize, PAGE_SIZE, 0, 0);
    if (CsrPortHeap == NULL) {
	/* Failure */
	DPRINT1("Couldn't create heap for CSR port\n");
	Status = STATUS_INSUFFICIENT_RESOURCES;
	goto Err;
    }

    /* The CSR connection is process infrastructure, not an application handle. */
    OBJECT_HANDLE_ATTRIBUTE_INFORMATION HandleInfo;
    HandleInfo.Inherit = FALSE;
    HandleInfo.ProtectFromClose = TRUE;
    Status = NtSetInformationObject(CsrApiPort, ObjectHandleFlagInformation, &HandleInfo,
				    sizeof(HandleInfo));
    if (!NT_SUCCESS(Status)) {
	DPRINT1("Couldn't protect CSR port handle (Status 0x%x)\n", Status);
	goto Err;
    }

    /* Return success */
    return STATUS_SUCCESS;

Err:
    if (CsrPortHeap) {
	RtlDestroyHeap(CsrPortHeap);
	CsrPortHeap = NULL;
    }
    if (CsrApiPort) {
	NtClose(CsrApiPort);
	CsrApiPort = NULL;
    }
    if (CsrCommPort) {
	NtDisconnectPort(CsrCommPort);
	CsrCommPort = 0;
    }
    return Status;
}

/*
 * @implemented
 */
NTAPI NTSTATUS CsrClientConnectToServer(_In_ PCWSTR ObjectDirectory,
					_In_ ULONG ServerId,
					_In_ PVOID ConnectionInfo,
					_Inout_ PULONG ConnectionInfoSize)
{
    DPRINT("CsrClientConnectToServer: %x %p\n", ServerId, ConnectionInfo);

    /* Validate the Connection Info */
    if (!ConnectionInfo || !ConnectionInfoSize || !*ConnectionInfoSize) {
	return STATUS_INVALID_PARAMETER;
    }

    /* Now check if connection info is given */
    CSR_API_MESSAGE ApiMessage;
    PCSR_CLIENT_CONNECT ClientConnect = &ApiMessage.Data.CsrClientConnect;
    PCSR_CAPTURE_BUFFER CaptureBuffer;

    /* Do we have a connection to CSR yet? */
    NTSTATUS Status;
    if (!CsrApiPort) {
	/* No, set it up now */
	Status = CsrpConnectToServer(ObjectDirectory);
	if (!NT_SUCCESS(Status)) {
	    /* Failed */
	    DPRINT1("Failure to connect to CSR\n");
	    return Status;
	}
    }

    /* Setup the connect message header */
    ClientConnect->ServerId = ServerId;
    ClientConnect->ConnectionInfoSize = *ConnectionInfoSize;

    /* Setup a buffer for the connection info */
    CaptureBuffer = CsrAllocateCaptureBuffer(1, ClientConnect->ConnectionInfoSize);
    if (CaptureBuffer == NULL) {
	return STATUS_INSUFFICIENT_RESOURCES;
    }

    /* Capture the connection info data */
    CsrCaptureMessageBuffer(CaptureBuffer, ConnectionInfo,
			    ClientConnect->ConnectionInfoSize,
			    &ClientConnect->ConnectionInfo);

    /* Return the allocated length */
    *ConnectionInfoSize = ClientConnect->ConnectionInfoSize;

    /* Call CSR */
    Status = CsrClientCallServer(&ApiMessage, CaptureBuffer,
				 CSR_CREATE_API_NUMBER(CSRSRV_SERVERDLL_INDEX,
						       CsrpClientConnect),
				 sizeof(*ClientConnect));

    /* Copy the updated connection info data back into the user buffer */
    RtlMoveMemory(ConnectionInfo, ClientConnect->ConnectionInfo, *ConnectionInfoSize);

    /* Free the capture buffer */
    CsrFreeCaptureBuffer(CaptureBuffer);

    DPRINT("Returning status: 0x%x.\n", Status);
    return Status;
}

/*
 * @implemented
 */
NTAPI NTSTATUS CsrClientCallServer(_Inout_ PCSR_API_MESSAGE ApiMessage,
				   _Inout_opt_ PCSR_CAPTURE_BUFFER CaptureBuffer,
				   _In_ CSR_API_NUMBER ApiNumber, _In_ ULONG DataLength)
{
    NTSTATUS Status;

    /* Make sure the length is valid */
    if (DataLength > sizeof(ApiMessage->Data)) {
	DPRINT1("DataLength too big: %u\n", DataLength);
	return STATUS_INVALID_PARAMETER;
    }

    /* TotalLength = header size + DataLength */
    ApiMessage->Header.Type = LPC_REQUEST;
    ApiMessage->Header.TotalLength =
	DataLength + sizeof(CSR_API_MESSAGE) - sizeof(ApiMessage->Data);

    /* Fill out the CSR Header */
    ApiMessage->ApiNumber = ApiNumber;
    ApiMessage->CsrCaptureData = NULL;

    DPRINT("API: %x, TotalLength: %x\n", ApiNumber, ApiMessage->Header.TotalLength);

    ULONG PointerCount;
    PULONG_PTR OffsetPointer;

    /* Check if we got a Capture Buffer */
    if (CaptureBuffer) {
	/*
	 * We have to convert from our local (client) view
	 * to the remote (server) view.
	 */
	ApiMessage->CsrCaptureData = (PVOID)((ULONG_PTR)CaptureBuffer + CsrPortMemoryDelta);

	/* Lock the buffer */
	CaptureBuffer->BufferEnd = NULL;

	/*
	 * Each client pointer inside the CSR message is converted into
	 * a server pointer, and each pointer to these message pointers
	 * is converted into an offset.
	 */
	PointerCount = CaptureBuffer->PointerCount;
	OffsetPointer = CaptureBuffer->PointerOffsetsArray;
	while (PointerCount--) {
	    if (*OffsetPointer != 0) {
		*(PULONG_PTR)*OffsetPointer += CsrPortMemoryDelta;
		*OffsetPointer -= (ULONG_PTR)ApiMessage;
	    }
	    ++OffsetPointer;
	}
    }

    /* Send the LPC Message */
    Status = NtRequestWaitReceivePort(CsrCommPort, &ApiMessage->Header,
				      &ApiMessage->Header,
				      sizeof(CSR_API_MESSAGE), NULL);

    /* Check if we got a Capture Buffer */
    if (CaptureBuffer) {
	/*
	 * We have to convert back from the remote (server) view
	 * to our local (client) view.
	 */
	ApiMessage->CsrCaptureData = (PVOID)((ULONG_PTR)ApiMessage->CsrCaptureData -
					     CsrPortMemoryDelta);

	/*
	 * Convert back the offsets into pointers to CSR message
	 * pointers, and convert back these message server pointers
	 * into client pointers.
	 */
	PointerCount = CaptureBuffer->PointerCount;
	OffsetPointer = CaptureBuffer->PointerOffsetsArray;
	while (PointerCount--) {
	    if (*OffsetPointer != 0) {
		*OffsetPointer += (ULONG_PTR)ApiMessage;
		*(PULONG_PTR)*OffsetPointer -= CsrPortMemoryDelta;
	    }
	    ++OffsetPointer;
	}
    }

    /* Check for success */
    if (!NT_SUCCESS(Status)) {
	/* We failed. Overwrite the return value with the failure. */
	DPRINT1("LPC Failed: %x\n", Status);
	ApiMessage->Status = Status;
    }

    /* Return the CSR Result */
    DPRINT("Got back: 0x%x\n", ApiMessage->Status);
    return ApiMessage->Status;
}

/*
 * @implemented
 */
NTAPI HANDLE CsrGetProcessId(VOID)
{
    return CsrProcessId;
}

/* EOF */
