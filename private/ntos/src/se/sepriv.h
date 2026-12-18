#pragma once

#include <ntos.h>

/* Handle attributes accepted by NtOpenProcessTokenEx and NtOpenThreadTokenEx. */
#define SE_VALID_TOKEN_HANDLE_ATTRIBUTES	(OBJ_INHERIT | OBJ_KERNEL_HANDLE)

/* Internal helper shared with the Executive tests. */
NTSTATUS SepOpenToken(IN PTHREAD Caller,
		      IN PTOKEN Token,
		      IN ACCESS_MASK DesiredAccess,
		      IN BOOLEAN OpenAsSelf,
		      IN ULONG HandleAttributes,
		      OUT HANDLE *TokenHandle);
NTSTATUS SepOpenThreadTokenObject(IN PTHREAD Caller,
				  IN PTHREAD TargetThread,
				  IN ACCESS_MASK DesiredAccess,
				  IN BOOLEAN OpenAsSelf,
				  IN ULONG HandleAttributes,
				  OUT HANDLE *TokenHandle);

/* Internal token query helper. Pointer fields are written as buffer offsets
 * for the NTDLL client stub to rebase. */
NTSTATUS SepQueryTokenInformation(IN PTOKEN Token,
				  IN TOKEN_INFORMATION_CLASS TokenInformationClass,
				  OUT OPTIONAL PVOID TokenInformationBuffer,
				  IN ULONG TokenInformationLength,
				  OUT OPTIONAL ULONG *ReturnLength);

NTSTATUS SepAdjustTokenPrivileges(IN OUT PTOKEN Token,
				  IN BOOLEAN DisableAllPrivileges,
				  IN OPTIONAL PTOKEN_PRIVILEGES NewState,
				  IN ULONG BufferLength,
				  OUT OPTIONAL PTOKEN_PRIVILEGES PreviousState,
				  OUT OPTIONAL ULONG *ReturnLength);
