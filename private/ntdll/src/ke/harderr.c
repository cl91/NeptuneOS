#include <ntdll.h>

static HARDERROR_RESPONSE RtlpNormalizeHardErrorResponse(IN ULONG Response)
{
    switch (Response) {
    case ResponseReturnToCaller:
    case ResponseNotHandled:
    case ResponseAbort:
    case ResponseCancel:
    case ResponseIgnore:
    case ResponseNo:
    case ResponseOk:
    case ResponseRetry:
    case ResponseYes:
    case ResponseTryAgain:
    case ResponseContinue:
	return (HARDERROR_RESPONSE)Response;
    default:
	return ResponseReturnToCaller;
    }
}

NTSTATUS NtRaiseHardError(IN NTSTATUS ErrorStatus,
			  IN ULONG NumberOfParameters,
			  IN ULONG UnicodeStringParameterMask,
			  IN PULONG_PTR Parameters,
			  IN HARDERROR_RESPONSE_OPTION ResponseOption,
			  OUT PHARDERROR_RESPONSE Response)
{
    if (Response == NULL) {
	return STATUS_INVALID_PARAMETER_6;
    }
    *Response = ResponseReturnToCaller;
    if (NumberOfParameters > MAXIMUM_HARDERROR_PARAMETERS) {
	return STATUS_INVALID_PARAMETER_2;
    }
    if (Parameters != NULL && NumberOfParameters == 0) {
	return STATUS_INVALID_PARAMETER_2;
    }
    if (Parameters == NULL && NumberOfParameters != 0) {
	return STATUS_INVALID_PARAMETER_4;
    }

    UCHAR Buffer[LPC_MAX_MESSAGE_LENGTH] = {};
    PHARDERROR_MSG Message = (PHARDERROR_MSG)Buffer;
    Message->Header.TotalLength = sizeof(HARDERROR_MSG);
    Message->Header.Type = LPC_ERROR_EVENT;
    Message->Status = ErrorStatus & ~HARDERROR_OVERRIDE_ERRORMODE;
    Message->ValidResponseOptions = ResponseOption;
    Message->Response = ResponseReturnToCaller;
    Message->NumberOfParameters = NumberOfParameters;
    Message->UnicodeStringParameterMask = UnicodeStringParameterMask;
    NtQuerySystemTime(&Message->ErrorTime);

    ULONG TailOffset = sizeof(HARDERROR_MSG);
    for (ULONG i = 0; i < NumberOfParameters; i++) {
	if (!(UnicodeStringParameterMask & (1UL << i))) {
	    Message->Parameters[i] = Parameters[i];
	    continue;
	}

	PUNICODE_STRING String = (PUNICODE_STRING)Parameters[i];
	if (!String || (String->Length & (sizeof(WCHAR) - 1)) ||
	    String->Length > String->MaximumLength ||
	    (String->Length && !String->Buffer)) {
	    return STATUS_INVALID_PARAMETER_4;
	}

	ULONG Utf8Length = 0;
	if (String->Length) {
	    if (String->Length > LPC_MAX_MESSAGE_LENGTH * 2) {
		return STATUS_BUFFER_TOO_SMALL;
	    }
	    NTSTATUS Status = RtlUnicodeToUTF8N(NULL, 0, &Utf8Length,
						String->Buffer, String->Length);
	    if (!NT_SUCCESS(Status)) {
		return Status;
	    }
	}
	if (TailOffset > LPC_MAX_MESSAGE_LENGTH ||
	    Utf8Length >= LPC_MAX_MESSAGE_LENGTH - TailOffset) {
	    return STATUS_BUFFER_TOO_SMALL;
	}

	PCHAR Destination = (PCHAR)Message + TailOffset;
	ULONG Written = 0;
	if (Utf8Length) {
	    NTSTATUS Status = RtlUnicodeToUTF8N(Destination, Utf8Length, &Written,
						String->Buffer, String->Length);
	    if (!NT_SUCCESS(Status) || Written != Utf8Length) {
		return !NT_SUCCESS(Status) ? Status : STATUS_INTERNAL_ERROR;
	    }
	}
	Destination[Written] = '\0';
	Message->Parameters[i] = TailOffset;
	TailOffset += Written + 1;
    }
    Message->Header.TotalLength = TailOffset;

    NTSTATUS Status = NtRequestExceptionPort(Message);
    if (NT_SUCCESS(Status)) {
	*Response = RtlpNormalizeHardErrorResponse(Message->Response);
    } else {
	*Response = ResponseReturnToCaller;
    }
    return Status;
}
