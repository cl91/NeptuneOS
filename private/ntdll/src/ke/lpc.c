#include <ntdll.h>

FORCEINLINE NTSTATUS KiMarshalPortMessage(IN PPORT_MESSAGE PortMessage,
					  IN OPTIONAL PPORT_VIEW LocalView,
					  OUT seL4_MessageInfo_t *MessageInfo)
{
    ULONG MessageLength = PortMessage->TotalLength;
    PORT_MESSAGE ShortMsg;
    if (MessageLength > NT_LPC_MAX_SHORT_MESSAGE_LENGTH) {
	/* If the message is larger than the amount of space in seL4 message
	 * registers, send the message through the mapped shared memory. */
	ULONG DataLength = MessageLength - sizeof(PORT_MESSAGE);
	if (!LocalView || LocalView->ViewSize < DataLength) {
	    assert(FALSE);
	    return STATUS_PORT_MESSAGE_TOO_LONG;
	}
	ShortMsg = *PortMessage;
	ShortMsg.Type |= LPC_LONG_MESSAGE;
	RtlCopyMemory(LocalView->ViewBase, PortMessage + 1, DataLength);
	PortMessage = &ShortMsg;
	MessageLength = sizeof(PORT_MESSAGE);
    } else {
	MessageLength = ALIGN_UP(MessageLength, ULONG_PTR);
    }

    /* Copy the message to seL4 message registers and reply to the client */
    assert(MessageLength <= NT_LPC_MAX_SHORT_MESSAGE_LENGTH);
    MessageLength /= sizeof(ULONG_PTR);
    PULONG_PTR Ptr = (PVOID)PortMessage;
    for (ULONG i = 0; i < MessageLength; i++) {
	seL4_SetMR(i, Ptr[i]);
    }
    *MessageInfo = seL4_MessageInfo_new(0, 0, 0, MessageLength);
    return STATUS_SUCCESS;
}

FORCEINLINE NTSTATUS KiUnmarshalPortMessage(IN seL4_MessageInfo_t Msg,
					    IN ULONG_PTR Badge,
					    OUT OPTIONAL ULONG_PTR *PortContext,
					    OUT PPORT_MESSAGE PortMessage,
					    IN ULONG MsgBufferLength,
					    IN OPTIONAL PPORT_VIEW LocalView)
{
    ULONG Label = seL4_MessageInfo_get_label(Msg);
    if (Label != seL4_NoError) {
	return Label < seL4_NumErrors ? SEL4_ERROR(Label) : STATUS_INVALID_MESSAGE;
    }

    if (MsgBufferLength < sizeof(PORT_MESSAGE)) {
	return STATUS_BUFFER_TOO_SMALL;
    }
    ULONG MessageLength = seL4_MessageInfo_get_length(Msg);
    if (MessageLength < sizeof(PORT_MESSAGE) / sizeof(ULONG_PTR)) {
	assert(FALSE);
	return STATUS_INVALID_MESSAGE;
    }
    if (MsgBufferLength < MessageLength * sizeof(ULONG_PTR)) {
	PortMessage->TotalLength = MessageLength;
	return STATUS_BUFFER_TOO_SMALL;
    }
    if (PortContext) {
	*PortContext = Badge;
    }
    PULONG_PTR Ptr = (PVOID)PortMessage;
    for (ULONG i = 0; i < MessageLength; i++) {
	Ptr[i] = seL4_GetMR(i);
    }
    BOOLEAN LongMsg = !!(PortMessage->Type & LPC_LONG_MESSAGE);
    if (LongMsg && !LocalView) {
	return STATUS_PORT_MESSAGE_TOO_LONG;
    }
    return STATUS_SUCCESS;
}

/*
 * Reply to client with the given message. If ReplyPort is 0, the port
 * being replied to is implicitly the one receving the last message.
 */
NTAPI NTSTATUS NtReplyPort(IN OPTIONAL LOCAL_HANDLE ReplyPort,
			   IN PPORT_MESSAGE ReplyMessage,
			   IN OPTIONAL PPORT_VIEW ServerView)
{
    seL4_MessageInfo_t MsgInfo;
    RET_ERR(KiMarshalPortMessage(ReplyMessage, ServerView, &MsgInfo));
    if (ReplyPort) {
	seL4_Send(LOCAL_HANDLE_TO_CAP(ReplyPort), MsgInfo);
    } else {
	seL4_Reply(MsgInfo);
    }
    return STATUS_SUCCESS;
}

/*
 * Port receive (client and server)
 */
NTAPI NTSTATUS NtReceivePort(IN LOCAL_HANDLE CommPort,
			     OUT OPTIONAL ULONG_PTR *PortContext,
			     OUT PPORT_MESSAGE ReceivedMessage,
			     IN ULONG MsgBufferLength,
			     IN OPTIONAL PPORT_VIEW LocalView)
{
    MWORD Badge = 0;
    seL4_MessageInfo_t Msg = seL4_Recv(LOCAL_HANDLE_TO_CAP(CommPort), &Badge);
    return KiUnmarshalPortMessage(Msg, Badge, PortContext, ReceivedMessage,
				  MsgBufferLength, LocalView);
}

/*
 * Save the reply cap (server)
 */
NTAPI NTSTATUS NtSaveReplyPort(IN LOCAL_HANDLE ReplyPort)
{
    assert(PsCapIsThreadPrivate(ReplyPort));
    /* The service capability resolves to the private inner CNode through its
     * slot-zero self-capability. The destination index and depth are therefore
     * relative to that inner CNode, not the full guarded CPtr. */
    MWORD Index = ReplyPort & ((1ULL << THREAD_INNER_CNODE_LOG2SIZE) - 1);
    int Error = seL4_CNode_SaveCaller(LOCAL_HANDLE_TO_CAP(PsGetCNodeOfLocalHandle(ReplyPort)),
				      Index, THREAD_INNER_CNODE_LOG2SIZE);
    if (Error != 0) {
	KeDbgDumpIPCError(Error);
	return SEL4_ERROR(Error);
    }
    return STATUS_SUCCESS;
}

/*
 * Reply and receive message from port (server)
 */
NTAPI NTSTATUS NtReplyWaitReceivePort(IN LOCAL_HANDLE CommPort,
				      IN OUT PPORT_MESSAGE ReplyMessage,
				      OUT OPTIONAL ULONG_PTR *PortContext,
				      OUT PPORT_MESSAGE ReceivedMessage,
				      IN ULONG MsgBufferLength,
				      IN OPTIONAL PPORT_VIEW ServerView)
{
    seL4_MessageInfo_t MsgInfo;
    RET_ERR(KiMarshalPortMessage(ReplyMessage, ServerView, &MsgInfo));
    MWORD Badge = 0;
    seL4_MessageInfo_t Msg = seL4_ReplyRecv(LOCAL_HANDLE_TO_CAP(CommPort), MsgInfo, &Badge);
    return KiUnmarshalPortMessage(Msg, Badge, PortContext, ReceivedMessage,
				  MsgBufferLength, ServerView);
}

/*
 * Send message through port (client)
 */
NTAPI NTSTATUS NtRequestPort(IN LOCAL_HANDLE CommPort,
			     IN PPORT_MESSAGE RequestMessage,
			     IN OPTIONAL PPORT_VIEW ClientView)
{
    seL4_MessageInfo_t MsgInfo;
    RET_ERR(KiMarshalPortMessage(RequestMessage, ClientView, &MsgInfo));
    seL4_Send(LOCAL_HANDLE_TO_CAP(CommPort), MsgInfo);
    return STATUS_SUCCESS;
}

/*
 * Send message through port and wait for reply (client)
 */
NTAPI NTSTATUS NtRequestWaitReceivePort(IN LOCAL_HANDLE CommPort,
					IN PPORT_MESSAGE RequestMessage,
					OUT PPORT_MESSAGE ReceivedMessage,
					IN ULONG MsgBufferLength,
					IN OPTIONAL PPORT_VIEW ClientView)
{
    seL4_MessageInfo_t MsgInfo;
    RET_ERR(KiMarshalPortMessage(RequestMessage, ClientView, &MsgInfo));
    MsgInfo = seL4_Call(LOCAL_HANDLE_TO_CAP(CommPort), MsgInfo);
    return KiUnmarshalPortMessage(MsgInfo, 0, NULL, ReceivedMessage,
				  MsgBufferLength, ClientView);
}
