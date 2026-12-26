#pragma once

#include <ntrtl.h>
#include <ntseapi.h>
#include <ntexapi.h>

/*
 * Port Object Access Masks
 */
#define PORT_CONNECT                    0x1
#define PORT_ALL_ACCESS                 (STANDARD_RIGHTS_REQUIRED | \
                                         SYNCHRONIZE | \
                                         PORT_CONNECT)

typedef struct _PORT_MESSAGE {
    ULONG Type;
    ULONG TotalLength;
} PORT_MESSAGE, *PPORT_MESSAGE;

C_ASSERT(sizeof(PORT_MESSAGE) == 8);

typedef struct _PORT_VIEW {
    HANDLE SectionHandle;
    ULONG SectionOffset;
    SIZE_T ViewSize;
    PVOID ViewBase;
    PVOID ViewRemoteBase;
} PORT_VIEW, *PPORT_VIEW;

typedef struct _REMOTE_PORT_VIEW {
    SIZE_T ViewSize;
    PVOID ViewBase;
} REMOTE_PORT_VIEW, *PREMOTE_PORT_VIEW;

#ifdef _WIN64
#define PORT_MAXIMUM_MESSAGE_LENGTH 512
#else
#define PORT_MAXIMUM_MESSAGE_LENGTH 256
#endif

#define LPC_MAX_MESSAGE_LENGTH PORT_MAXIMUM_MESSAGE_LENGTH
#define LPC_MAX_DATA_LENGTH (LPC_MAX_MESSAGE_LENGTH - sizeof(PORT_MESSAGE))

/*
 * LPC Message Types
 */
typedef enum _LPC_TYPE {
    LPC_REQUEST,
    LPC_REPLY,
    LPC_PORT_CLOSED,
    LPC_CLIENT_DIED,
    LPC_EXCEPTION,
    LPC_DEBUG_EVENT,
    LPC_ERROR_EVENT, /* Hard error event */
    LPC_CONNECTION_REQUEST,
    LPC_MAXIMUM	     /* Start of the user-definable LPC type number */
} LPC_TYPE;

#define LPC_CONTINUATION_REQUIRED           0x2000
#define LPC_NO_IMPERSONATE                  0x4000
#define LPC_LONG_MESSAGE                    (CSHORT)((USHORT)0x8000)

/*
 * Hard Error LPC Message
 */
typedef struct _HARDERROR_MSG {
    PORT_MESSAGE Header;
    NTSTATUS Status;
    LARGE_INTEGER ErrorTime;
    ULONG ValidResponseOptions;
    ULONG Response;
    ULONG NumberOfParameters;
    ULONG UnicodeStringParameterMask; /* If the i-th bit is set, the i-th parameter in the
				       * parameter array below will be an offset from the
				       * start of this struct pointing to a NUL-terminated
				       * UTF-8 string. */
    ULONG_PTR Parameters[MAXIMUM_HARDERROR_PARAMETERS];
} HARDERROR_MSG, *PHARDERROR_MSG;

#ifndef _NTOSKRNL_

/*
 * Port creation (server)
 */
NTAPI NTSYSAPI NTSTATUS NtCreatePort(OUT PHANDLE PortHandle,
				     OUT PLOCAL_HANDLE CommPortHandle,
				     IN OPTIONAL POBJECT_ATTRIBUTES ObjectAttributes,
				     IN ULONG MaxMessageLength,
				     IN OPTIONAL PSECURITY_QUALITY_OF_SERVICE SecurityQos);

/*
 * Port listening (server)
 *
 * The initial Message->TotalLength specifies the receive buffer size. On
 * success, it is replaced by the actual message length.
 */
NTAPI NTSYSAPI NTSTATUS NtListenPort(IN HANDLE PortHandle,
				     OUT CLIENT_ID *ClientId,
				     OUT PULONG MessageId,
				     IN OUT PPORT_MESSAGE Message);

/*
 * Exception port request (client)
 */
NTAPI NTSYSAPI NTSTATUS NtRequestExceptionPort(IN OUT PHARDERROR_MSG HardErrorMessage);

/*
 * Exception port reply (server)
 */
NTAPI NTSYSAPI NTSTATUS NtReplyExceptionPort(IN HANDLE PortHandle,
					     IN PCLIENT_ID ClientId,
					     IN ULONG MessageId,
					     IN HARDERROR_RESPONSE Response);

/*
 * Debug port reply (server)
 */
NTAPI NTSYSAPI NTSTATUS NtReplyDebugPort(IN HANDLE PortHandle,
					 IN PCLIENT_ID ClientId,
					 IN ULONG MessageId,
					 IN NTSTATUS ContinueStatus);

/*
 * Port accept (server)
 *
 * ConnectionReply optionally returns modified connection data to the blocked
 * NtConnectPort caller. It may be shorter than the original connection message,
 * but cannot exceed its length. Servers correlate connection messages by
 * ClientId and do not allocate a message ID for them.
 *
 * The ServerView and ClientView are views to an optional section object used to
 * spill message bodies that are too large to fit in the fixed seL4 IPC buffer.
 * Note that CSRSS allocates its own port views and pass them to clients in the
 * connection info. Those are unrelated to the ServerView and ClientView below.
 */
NTAPI NTSYSAPI NTSTATUS NtAcceptPort(OUT OPTIONAL HANDLE *EventHandle,
				     IN HANDLE PortHandle,
				     IN ULONG_PTR PortContext,
				     IN PCLIENT_ID ClientId,
				     IN BOOLEAN AcceptConnection,
				     IN OPTIONAL PPORT_MESSAGE ConnectionReply,
				     IN OUT OPTIONAL PPORT_VIEW ServerView,
				     OUT OPTIONAL PREMOTE_PORT_VIEW ClientView);

/*
 * Reply port reservation (server)
 */
NTAPI NTSYSAPI NTSTATUS NtReserveReplyPort(IN HANDLE PortHandle,
					   IN PCLIENT_ID ClientId,
					   OUT LOCAL_HANDLE *ReplyPort);

/*
 * Port opening (client)
 */
#ifdef _MSC_VER
NTAPI NTSYSAPI NTSTATUS NtOpenPort(OUT HANDLE *PortHandle,
				   IN POBJECT_ATTRIBUTES ObjectAttributes,
				   IN ACCESS_MASK DesiredAccess);
#endif
NTAPI NTSYSAPI NTSTATUS NtOpenPortA(OUT HANDLE *PortHandle,
				    IN POBJECT_ATTRIBUTES_ANSI ObjectAttributes,
				    IN ACCESS_MASK DesiredAccess);

/*
 * Port connection (client)
 *
 * ConnectionInformation is an optional in/out PORT_MESSAGE. The reply returned
 * by the server has a TotalLength no greater than the original message length.
 *
 * ClientView and ServerView are message-spill mappings (see comment in NtAcceptPort).
 */
NTAPI NTSYSAPI NTSTATUS NtConnectPort(IN HANDLE PortHandle,
				      IN PSECURITY_QUALITY_OF_SERVICE SecurityQos,
				      OUT LOCAL_HANDLE *CommPortHandle,
				      OUT OPTIONAL HANDLE *EventHandle,
				      IN OUT OPTIONAL PPORT_VIEW ClientView,
				      IN OPTIONAL PSID RequiredServerSid,
				      IN OUT OPTIONAL PREMOTE_PORT_VIEW ServerView,
				      OUT OPTIONAL PULONG MaxMessageLength,
				      IN OUT OPTIONAL PPORT_MESSAGE ConnectionInformation);

/*
 * Port disconnection (client)
 */
NTAPI NTSYSAPI NTSTATUS NtDisconnectPort(IN LOCAL_HANDLE CommPortHandle);

/*
 * Port reply (server)
 */
NTAPI NTSYSAPI NTSTATUS NtReplyPort(IN OPTIONAL LOCAL_HANDLE ReplyPort,
				    IN PPORT_MESSAGE ReplyMessage,
				    IN OPTIONAL PPORT_VIEW ServerView);

/*
 * Save the reply cap (server)
 */
NTAPI NTSYSAPI NTSTATUS NtSaveReplyPort(IN LOCAL_HANDLE ReplyPort);

/*
 * Port receive (client and server)
 */
NTAPI NTSYSAPI NTSTATUS NtReceivePort(IN LOCAL_HANDLE CommPortHandle,
				      OUT OPTIONAL ULONG_PTR *PortContext,
				      OUT PPORT_MESSAGE ReceivedMessage,
				      IN ULONG MsgBufferLength,
				      IN OPTIONAL PPORT_VIEW LocalView);

/*
 * Reply and receive message from port (server)
 */
NTAPI NTSYSAPI NTSTATUS NtReplyWaitReceivePort(IN LOCAL_HANDLE CommPortHandle,
					       IN OUT PPORT_MESSAGE ReplyMessage,
					       OUT OPTIONAL ULONG_PTR *PortContext,
					       OUT PPORT_MESSAGE ReceivedMessage,
					       IN ULONG MsgBufferLength,
					       IN OPTIONAL PPORT_VIEW ServerView);

/*
 * Send message through port (client)
 */
NTAPI NTSYSAPI NTSTATUS NtRequestPort(IN LOCAL_HANDLE CommPortHandle,
				      IN PPORT_MESSAGE RequestMessage,
				      IN OPTIONAL PPORT_VIEW ClientView);

/*
 * Send message through port and wait for reply (client)
 */
NTAPI NTSYSAPI NTSTATUS NtRequestWaitReceivePort(IN LOCAL_HANDLE CommPortHandle,
						 IN PPORT_MESSAGE RequestMessage,
						 OUT PPORT_MESSAGE ReceivedMessage,
						 IN ULONG MsgBufferLength,
						 IN OPTIONAL PPORT_VIEW ClientView);

#endif	/* !defined(_NTOSKRNL_) */
