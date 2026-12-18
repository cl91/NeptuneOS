#pragma once

#include <nt.h>

/*
 * Token object.
 *
 * Keep the token body private to the NT Executive; clients only ever see
 * handles to token objects.
 */
typedef struct _SEP_TOKEN_SID {
    ULONG Attributes;
    ULONG Length;
    UCHAR Sid[SECURITY_MAX_SID_SIZE];
} SEP_TOKEN_SID, *PSEP_TOKEN_SID;

#define SEP_TOKEN_FLAG_SANDBOX_INERT	0x00000001

typedef struct _TOKEN {
    TOKEN_TYPE Type;
    SECURITY_IMPERSONATION_LEVEL ImpersonationLevel;
    LUID TokenId;
    LUID AuthenticationId;
    LUID ModifiedId;
    LUID OriginatingLogonSession;
    LARGE_INTEGER ExpirationTime;
    TOKEN_SOURCE Source;
    ULONG SessionId;
    ULONG Flags;
    ULONG DynamicCharged;
    ULONG DynamicAvailable;
    SEP_TOKEN_SID User;
    SEP_TOKEN_SID Owner;
    SEP_TOKEN_SID PrimaryGroup;
    ULONG GroupCount;
    PSEP_TOKEN_SID Groups;
    ULONG RestrictedSidCount;
    PSEP_TOKEN_SID RestrictedSids;
    ULONG PrivilegeCount;
    PLUID_AND_ATTRIBUTES Privileges;
    PACL DefaultDacl;
} TOKEN, *PTOKEN;

/* token.c */
NTSTATUS SeInitSystemPhase0();
NTSTATUS SeCreatePrimaryToken(IN OPTIONAL PTOKEN ParentToken, OUT PTOKEN *Token);
NTSTATUS SeCreateImpersonationToken(IN SECURITY_IMPERSONATION_LEVEL Level,
				    OUT PTOKEN *Token);
