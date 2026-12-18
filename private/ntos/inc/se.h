#pragma once

#include <nt.h>

/*
 * Token object.
 *
 * The security identity and privilege fields will be added when querying and
 * adjusting tokens is implemented. Keep the token body private to the NT
 * Executive; clients only ever see handles to token objects.
 */
typedef struct _TOKEN {
    TOKEN_TYPE Type;
    SECURITY_IMPERSONATION_LEVEL ImpersonationLevel;
} TOKEN, *PTOKEN;

/* token.c */
NTSTATUS SeInitSystemPhase0();
NTSTATUS SeCreatePrimaryToken(IN OPTIONAL PTOKEN ParentToken, OUT PTOKEN *Token);
NTSTATUS SeCreateImpersonationToken(IN SECURITY_IMPERSONATION_LEVEL Level,
				    OUT PTOKEN *Token);
