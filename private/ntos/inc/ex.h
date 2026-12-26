#pragma once

#include <nt.h>
#include <sel4/sel4.h>
#include <pool.h>
#include "ke.h"
#include "mm.h"

#define EX_POOL_TAG(Tag0, Tag1, Tag2, Tag3)	((((Tag3) & 0x7fUL) << 24) \
						 | (((Tag2) & 0x7fUL) << 16) \
						 | (((Tag1) & 0x7fUL) << 8) \
						 | ((Tag0) & 0x7fUL))
#define EX_POOL_GET_TAG0(Tag)			((CHAR)(Tag & 0x7fUL))
#define EX_POOL_GET_TAG1(Tag)			((CHAR)(((Tag) >> 8) & 0x7fUL))
#define EX_POOL_GET_TAG2(Tag)			((CHAR)(((Tag) >> 16)& 0x7fUL))
#define EX_POOL_GET_TAG3(Tag)			((CHAR)(((Tag) >> 24) & 0x7fUL))

#define NTOS_EX_TAG				(EX_POOL_TAG('n','t','e','x'))

/*
 * Event object. This is the Executive object for KEVENT.
 */
typedef struct _EVENT_OBJECT {
    KEVENT Event;
    LIST_ENTRY Link;
} EVENT_OBJECT, *PEVENT_OBJECT;

/*
 * LPC port object.
 */
typedef struct _LPC_PORT_OBJECT {
    IPC_ENDPOINT Endpoint;
    LIST_ENTRY ServerProcessLink;
    AVL_TREE Connections;
    KSEMAPHORE ConnectionRequested;
    LIST_ENTRY QueuedConnections;
    LIST_ENTRY QueuedMessages;
    LIST_ENTRY ActiveMessages;
    ULONG NextMessageId;
    ULONG MaxMessageLength;
    BOOLEAN Closed;
} LPC_PORT_OBJECT, *PLPC_PORT_OBJECT;

typedef enum _LPC_PORT_MESSAGE_TYPE {
    LpcPortExceptionMessage,
    LpcPortDebugMessage
} LPC_PORT_MESSAGE_TYPE, *PLPC_PORT_MESSAGE_TYPE;

typedef enum _LPC_PORT_MESSAGE_STATE {
    LpcPortMessageQueued,
    LpcPortMessageActive,
    LpcPortMessageCompleted
} LPC_PORT_MESSAGE_STATE, *PLPC_PORT_MESSAGE_STATE;

/*
 * A hard error or debug message queued on an LPC connection port. We allow
 * special types of LPC messages be sent over the connection port (in addition
 * to the regular communication port messages, sent and received purely on
 * the client-side) that are mediated by the NT Executive server. This allows
 * the subsystem clients to send special messages to the subsystem servers
 * without establishing a port connection first. Subsystem servers can reply
 * to these messages using the NtReplyExceptionPort and NtReplyDebugPort API.
 */
typedef struct _LPC_PORT_MESSAGE {
    LIST_ENTRY Link;		/* Link in QueuedMessages or ActiveMessages */
    PLPC_PORT_OBJECT PortObject;
    struct _THREAD *ClientThread;
    CLIENT_ID ClientId;
    ULONG MessageId;
    LPC_PORT_MESSAGE_TYPE Type;
    LPC_PORT_MESSAGE_STATE State;
    KEVENT Replied;
    NTSTATUS CompletionStatus;
    ULONG ReplyStatus;
    ULONG MessageLength;
    union {
	HARDERROR_MSG Exception;
	DBGKM_MSG Debug;
	UCHAR Buffer[LPC_MAX_MESSAGE_LENGTH];
    } Message;
} LPC_PORT_MESSAGE, *PLPC_PORT_MESSAGE;

/*
 * LPC port connection.
 */
typedef struct _LPC_PORT_CONNECTION {
    union {
	AVL_NODE Node;	    /* Key is thread id. */
	LIST_ENTRY Link;    /* List link for queued connection list */
    };			    /* A connection object that has been attached to the client
			     * thread is always either in the connection AVL tree or the
			     * queued connection list of the port object. */
    PLPC_PORT_OBJECT PortObject;
    struct _THREAD *ClientThread;
    IPC_ENDPOINT ClientEndpoint;
    union {
	LIST_ENTRY ThreadLink;	/* List link for ClientThread::LpcConnectionList */
	CLIENT_ID OldClientId;	/* Client ID of the dead client. */
    };
    KEVENT Connected;
    PEVENT_OBJECT EventObject;
    CAP_TREE_NODE ReplyPort;
    ULONG_PTR PortContext;
    PVOID ConnectionInformation;
    ULONG ConnectionInformationLength;
    NTSTATUS ClientExitStatus;	/* If non-zero, this represents the status that the server
				 * should receive when a port is closed. In this case the
				 * union above has the exiting client ID, and the connection
				 * is detached from the client thread (ClientThread == NULL). */
    BOOLEAN ConnectionInserted;	/* TRUE if the connection is inserted into the AVL tree. */
    BOOLEAN ConnectionRefused;
    BOOLEAN ConnectionAccepted;
} LPC_PORT_CONNECTION, *PLPC_PORT_CONNECTION;

/*
 * This can only be called in non-async functions
 */
#define ExAllocatePoolEx(Var, Type, Size, Tag, OnError)			\
    {} Type *Var = (Type *)ExAllocatePoolWithTag(Size, Tag);		\
    if ((Var) == NULL) {						\
	DbgPrint("Allocation of 0x%zx bytes for variable %s of type"	\
		 " (%s *) failed in function %s @ %s:%d\n",		\
		 (MWORD)Size, #Var, #Type,				\
		 __func__, __FILE__, __LINE__);				\
	{OnError;}							\
	COMPILE_CHECK_ASYNC_RETURN;					\
	return STATUS_NO_MEMORY;					\
    }

/*
 * This can only be called inside async functions
 */
#define ExAllocatePoolAsync(State, Var, Type, Size, Tag, OnError)	\
    {} Type *Var = (Type *)ExAllocatePoolWithTag(Size, Tag);		\
    if ((Var) == NULL) {						\
	DbgPrint("Allocation of 0x%zx bytes for variable %s of type"	\
		 " (%s *) failed in function %s @ %s:%d\n",		\
		 (MWORD) Size, #Var, #Type,				\
		 __func__, __FILE__, __LINE__);				\
	{OnError;}							\
	ASYNC_RETURN(State, STATUS_NO_MEMORY);				\
    }

/*
 * Creation context for the timer object creation routine
 */
typedef struct _TIMER_OBJ_CREATE_CONTEXT {
    TIMER_TYPE Type;
} TIMER_OBJ_CREATE_CONTEXT, *PTIMER_OBJ_CREATE_CONTEXT;

/* event.c */
struct _PROCESS;
struct _HANDLE_TABLE_ENTRY;
NTSTATUS ExCreateEvent(IN struct _PROCESS *Process,
		       IN EVENT_TYPE EventType,
		       IN ACCESS_MASK DesiredAccess,
		       IN ULONG HandleAttributes,
		       OUT PEVENT_OBJECT *Event,
		       OUT HANDLE *EventHandle,
		       OUT struct _HANDLE_TABLE_ENTRY **HandleTableEntry);

/* init.c */
NTSTATUS ExInitSystemPhase0(seL4_BootInfo *Bootinfo);
NTSTATUS ExInitSystemPhase1();

/* lpc.c */
VOID ExClosePort(IN PLPC_PORT_OBJECT PortObject);
VOID ExClosePortConnection(IN PLPC_PORT_CONNECTION Connection,
			   IN NTSTATUS ClientExitStatus);

/* pool.c */
NTSTATUS ExInitializePool(IN MWORD HeapStart, IN LONG NumPages);
PVOID ExAllocatePoolWithTag(IN MWORD NumberOfBytes, IN ULONG Tag);
VOID ExFreePoolWithTag(IN PCVOID Ptr, IN ULONG Tag);
BOOLEAN ExCheckPoolObjectTag(IN PCVOID Ptr, IN ULONG Tag);
