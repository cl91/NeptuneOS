#include "umtests.h"

#define TEST_CHECK(Expression)                                          \
    do {                                                                \
	if (!(Expression)) {                                            \
	    VgaPrint("Token test check failed at line %d\n", __LINE__); \
	    Status = STATUS_UNSUCCESSFUL;                               \
	    goto out;                                                   \
	}                                                               \
    } while (0)

static BOOLEAN TokenSidInBuffer(IN PVOID Buffer,
				IN ULONG BufferLength,
				IN PSID Sid)
{
    if (Sid == NULL ||
	(ULONG_PTR)Sid < (ULONG_PTR)Buffer ||
	(ULONG_PTR)Sid - (ULONG_PTR)Buffer > BufferLength ||
	BufferLength - ((ULONG_PTR)Sid - (ULONG_PTR)Buffer) <
	    FIELD_OFFSET(SID, SubAuthority)) {
	return FALSE;
    }
    PISID Header = Sid;
    if (Header->Revision != SID_REVISION ||
	Header->SubAuthorityCount > SID_MAX_SUB_AUTHORITIES) {
	return FALSE;
    }
    ULONG Length = RtlLengthSid(Sid);
    return Length <= BufferLength - ((ULONG_PTR)Sid - (ULONG_PTR)Buffer);
}

static NTSTATUS QueryTokenInformation(IN HANDLE Token,
				      IN TOKEN_INFORMATION_CLASS Class,
				      OUT PVOID *Buffer,
				      OUT PULONG ReturnLength)
{
    *Buffer = NULL;
    *ReturnLength = 0;
    ULONG RequiredLength = 0;
    NTSTATUS Status = NtQueryInformationToken(Token, Class, NULL, 0,
					      &RequiredLength);
    if (Status != STATUS_BUFFER_TOO_SMALL || RequiredLength == 0) {
	return STATUS_UNSUCCESSFUL;
    }
    *Buffer = RtlAllocateHeap(RtlGetProcessHeap(), 0, RequiredLength);
    if (*Buffer == NULL) {
	return STATUS_NO_MEMORY;
    }
    ULONG Length = 0;
    Status = NtQueryInformationToken(Token, Class, *Buffer, RequiredLength,
				     &Length);
    if (!NT_SUCCESS(Status) || Length != RequiredLength) {
	RtlFreeHeap(RtlGetProcessHeap(), 0, *Buffer);
	*Buffer = NULL;
	return STATUS_UNSUCCESSFUL;
    }
    *ReturnLength = Length;
    return STATUS_SUCCESS;
}

static PLUID_AND_ATTRIBUTES FindTokenPrivilege(IN PTOKEN_PRIVILEGES Privileges,
					       IN ULONG Privilege)
{
    LUID Luid = RtlConvertUlongToLuid(Privilege);
    for (ULONG i = 0; i < Privileges->PrivilegeCount; i++) {
	if (RtlEqualLuid(&Privileges->Privileges[i].Luid, &Luid)) {
	    return &Privileges->Privileges[i];
	}
    }
    return NULL;
}

static NTSTATUS QueryTokenPrivilege(IN HANDLE Token,
				    IN ULONG Privilege,
				    OUT PBOOLEAN Present,
				    OUT PULONG Attributes)
{
    PVOID Buffer = NULL;
    ULONG Length = 0;

    *Present = FALSE;
    *Attributes = 0;
    NTSTATUS Status = QueryTokenInformation(Token, TokenPrivileges,
					    &Buffer, &Length);
    if (!NT_SUCCESS(Status)) {
	return Status;
    }
    PLUID_AND_ATTRIBUTES Entry = FindTokenPrivilege(Buffer, Privilege);
    if (Entry != NULL) {
	*Present = TRUE;
	*Attributes = Entry->Attributes;
    }
    RtlFreeHeap(RtlGetProcessHeap(), 0, Buffer);
    return STATUS_SUCCESS;
}

NTSTATUS TestTokenOpen(VOID)
{
    HANDLE Token = (HANDLE)(ULONG_PTR)0xdeadbeef;
    NTSTATUS Status = NtOpenProcessToken(NtCurrentProcess(), READ_CONTROL | TOKEN_QUERY,
					 &Token);
    if (!NT_SUCCESS(Status) || Token == NULL || Token == (HANDLE)(ULONG_PTR)0xdeadbeef) {
	return STATUS_UNSUCCESSFUL;
    }
    Status = NtClose(Token);
    if (!NT_SUCCESS(Status)) {
	return Status;
    }

    Token = (HANDLE)(ULONG_PTR)0xdeadbeef;
    Status = NtOpenProcessTokenEx(NtCurrentProcess(), TOKEN_QUERY,
				  OBJ_INHERIT | OBJ_KERNEL_HANDLE, &Token);
    if (!NT_SUCCESS(Status) || Token == NULL || Token == (HANDLE)(ULONG_PTR)0xdeadbeef) {
	return STATUS_UNSUCCESSFUL;
    }
    Status = NtClose(Token);
    if (!NT_SUCCESS(Status)) {
	return Status;
    }

    Token = (HANDLE)(ULONG_PTR)0xdeadbeef;
    Status = NtOpenProcessTokenEx(NtCurrentProcess(), TOKEN_QUERY, OBJ_CASE_INSENSITIVE,
				  &Token);
    if (Status != STATUS_INVALID_PARAMETER || Token != (HANDLE)(ULONG_PTR)0xdeadbeef) {
	return STATUS_UNSUCCESSFUL;
    }

    Token = (HANDLE)(ULONG_PTR)0xdeadbeef;
    Status = NtOpenProcessToken(NtCurrentProcess(), GENERIC_READ, &Token);
    if (!NT_SUCCESS(Status) || Token == NULL) {
	return STATUS_UNSUCCESSFUL;
    }
    Status = NtClose(Token);
    if (!NT_SUCCESS(Status)) {
	return Status;
    }

    Token = (HANDLE)(ULONG_PTR)0xdeadbeef;
    Status = NtOpenProcessToken(NtCurrentProcess(), SYNCHRONIZE, &Token);
    if (Status != STATUS_ACCESS_DENIED || Token != (HANDLE)(ULONG_PTR)0xdeadbeef) {
	return STATUS_UNSUCCESSFUL;
    }

    Token = (HANDLE)(ULONG_PTR)0xdeadbeef;
    Status = NtOpenThreadToken(NtCurrentThread(), TOKEN_QUERY, FALSE, &Token);
    if (Status != STATUS_NO_TOKEN || Token != (HANDLE)(ULONG_PTR)0xdeadbeef) {
	return STATUS_UNSUCCESSFUL;
    }

    Token = (HANDLE)(ULONG_PTR)0xdeadbeef;
    Status = NtOpenThreadTokenEx(NtCurrentThread(), TOKEN_QUERY, TRUE, OBJ_KERNEL_HANDLE,
				 &Token);
    if (Status != STATUS_NO_TOKEN || Token != (HANDLE)(ULONG_PTR)0xdeadbeef) {
	return STATUS_UNSUCCESSFUL;
    }

    Status = NtOpenProcessToken(NtCurrentThread(), TOKEN_QUERY, &Token);
    if (NT_SUCCESS(Status)) {
	return STATUS_UNSUCCESSFUL;
    }

    return STATUS_SUCCESS;
}

NTSTATUS TestTokenQuery(VOID)
{
    NTSTATUS Status;
    HANDLE Token = NULL;
    HANDLE QueryOnlyToken = NULL;
    PVOID Buffer = NULL;
    ULONG Length = 0;
    LUID SystemLuid = SYSTEM_LUID;

    Status = NtOpenProcessToken(NtCurrentProcess(),
				TOKEN_QUERY | TOKEN_QUERY_SOURCE, &Token);
    TEST_CHECK(NT_SUCCESS(Status));

    SID_IDENTIFIER_AUTHORITY NtAuthority = SECURITY_NT_AUTHORITY;
    SID_IDENTIFIER_AUTHORITY WorldAuthority = SECURITY_WORLD_SID_AUTHORITY;
    UCHAR SystemSidBuffer[SECURITY_MAX_SID_SIZE];
    UCHAR AdministratorsSidBuffer[SECURITY_MAX_SID_SIZE];
    UCHAR EveryoneSidBuffer[SECURITY_MAX_SID_SIZE];
    PSID SystemSid = (PSID)SystemSidBuffer;
    PSID AdministratorsSid = (PSID)AdministratorsSidBuffer;
    PSID EveryoneSid = (PSID)EveryoneSidBuffer;
    TEST_CHECK(NT_SUCCESS(RtlInitializeSid(SystemSid, &NtAuthority, 1)));
    *RtlSubAuthoritySid(SystemSid, 0) = SECURITY_LOCAL_SYSTEM_RID;
    TEST_CHECK(NT_SUCCESS(RtlInitializeSid(AdministratorsSid, &NtAuthority, 2)));
    *RtlSubAuthoritySid(AdministratorsSid, 0) =	SECURITY_BUILTIN_DOMAIN_RID;
    *RtlSubAuthoritySid(AdministratorsSid, 1) = DOMAIN_ALIAS_RID_ADMINS;
    TEST_CHECK(NT_SUCCESS(RtlInitializeSid(EveryoneSid, &WorldAuthority, 1)));
    *RtlSubAuthoritySid(EveryoneSid, 0) = SECURITY_WORLD_RID;

    Status = QueryTokenInformation(Token, TokenUser, &Buffer, &Length);
    TEST_CHECK(NT_SUCCESS(Status));
    PTOKEN_USER User = Buffer;
    TEST_CHECK(TokenSidInBuffer(Buffer, Length, User->User.Sid));
    TEST_CHECK(RtlEqualSid(User->User.Sid, SystemSid));
    RtlFreeHeap(RtlGetProcessHeap(), 0, Buffer);
    Buffer = NULL;

    Status = QueryTokenInformation(Token, TokenOwner, &Buffer, &Length);
    TEST_CHECK(NT_SUCCESS(Status));
    PTOKEN_OWNER Owner = Buffer;
    TEST_CHECK(TokenSidInBuffer(Buffer, Length, Owner->Owner));
    TEST_CHECK(RtlEqualSid(Owner->Owner, SystemSid));
    RtlFreeHeap(RtlGetProcessHeap(), 0, Buffer);
    Buffer = NULL;

    Status = QueryTokenInformation(Token, TokenPrimaryGroup, &Buffer, &Length);
    TEST_CHECK(NT_SUCCESS(Status));
    PTOKEN_PRIMARY_GROUP PrimaryGroup = Buffer;
    TEST_CHECK(TokenSidInBuffer(Buffer, Length, PrimaryGroup->PrimaryGroup));
    TEST_CHECK(RtlEqualSid(PrimaryGroup->PrimaryGroup, SystemSid));
    RtlFreeHeap(RtlGetProcessHeap(), 0, Buffer);
    Buffer = NULL;

    Status = QueryTokenInformation(Token, TokenGroups, &Buffer, &Length);
    TEST_CHECK(NT_SUCCESS(Status));
    PTOKEN_GROUPS Groups = Buffer;
    ULONG GroupCount = Groups->GroupCount;
    TEST_CHECK(GroupCount == 2);
    PSID_AND_ATTRIBUTES GroupEntries = Groups->Groups;
    TEST_CHECK(TokenSidInBuffer(Buffer, Length, GroupEntries[0].Sid));
    TEST_CHECK(TokenSidInBuffer(Buffer, Length, GroupEntries[1].Sid));
    TEST_CHECK(RtlEqualSid(GroupEntries[0].Sid, AdministratorsSid));
    TEST_CHECK(RtlEqualSid(GroupEntries[1].Sid, EveryoneSid));
    TEST_CHECK((GroupEntries[0].Attributes &
		(SE_GROUP_MANDATORY | SE_GROUP_ENABLED_BY_DEFAULT |
		 SE_GROUP_ENABLED)) ==
	       (SE_GROUP_MANDATORY | SE_GROUP_ENABLED_BY_DEFAULT |
		SE_GROUP_ENABLED));
    RtlFreeHeap(RtlGetProcessHeap(), 0, Buffer);
    Buffer = NULL;

    ULONG PrivilegeCount = SE_MAX_WELL_KNOWN_PRIVILEGE - SE_MIN_WELL_KNOWN_PRIVILEGE + 1;
    Status = QueryTokenInformation(Token, TokenPrivileges, &Buffer, &Length);
    TEST_CHECK(NT_SUCCESS(Status));
    PTOKEN_PRIVILEGES Privileges = Buffer;
    TEST_CHECK(Privileges->PrivilegeCount == PrivilegeCount);
    TEST_CHECK(Privileges->Privileges[0].Luid.LowPart == SE_MIN_WELL_KNOWN_PRIVILEGE);
    TEST_CHECK(Privileges->Privileges[PrivilegeCount - 1].Luid.LowPart ==
	       SE_MAX_WELL_KNOWN_PRIVILEGE);
    TEST_CHECK(Privileges->Privileges[0].Attributes & SE_PRIVILEGE_ENABLED);
    RtlFreeHeap(RtlGetProcessHeap(), 0, Buffer);
    Buffer = NULL;

    Status = QueryTokenInformation(Token, TokenDefaultDacl, &Buffer, &Length);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(Length == sizeof(TOKEN_DEFAULT_DACL));
    TEST_CHECK(((PTOKEN_DEFAULT_DACL)Buffer)->DefaultDacl == NULL);
    RtlFreeHeap(RtlGetProcessHeap(), 0, Buffer);
    Buffer = NULL;

    Status = QueryTokenInformation(Token, TokenSource, &Buffer, &Length);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(Length == sizeof(TOKEN_SOURCE));
    PTOKEN_SOURCE Source = Buffer;
    TEST_CHECK(memcmp(Source->SourceName, "*SYSTEM*",
		      TOKEN_SOURCE_LENGTH) == 0);
    TEST_CHECK(RtlEqualLuid(&Source->SourceIdentifier, &SystemLuid));
    RtlFreeHeap(RtlGetProcessHeap(), 0, Buffer);
    Buffer = NULL;

    Status = QueryTokenInformation(Token, TokenType, &Buffer, &Length);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(Length == sizeof(TOKEN_TYPE));
    TEST_CHECK(*(PTOKEN_TYPE)Buffer == TokenPrimary);
    RtlFreeHeap(RtlGetProcessHeap(), 0, Buffer);
    Buffer = NULL;

    Status = QueryTokenInformation(Token, TokenStatistics, &Buffer, &Length);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(Length == sizeof(TOKEN_STATISTICS));
    PTOKEN_STATISTICS Statistics = Buffer;
    TEST_CHECK(Statistics->TokenId.LowPart != 0);
    TEST_CHECK(RtlEqualLuid(&Statistics->AuthenticationId, &SystemLuid));
    TEST_CHECK(Statistics->TokenType == TokenPrimary);
    TEST_CHECK(Statistics->GroupCount == GroupCount);
    TEST_CHECK(Statistics->PrivilegeCount == PrivilegeCount);
    RtlFreeHeap(RtlGetProcessHeap(), 0, Buffer);
    Buffer = NULL;

    Status = QueryTokenInformation(Token, TokenRestrictedSids, &Buffer, &Length);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(((PTOKEN_GROUPS)Buffer)->GroupCount == 0);
    RtlFreeHeap(RtlGetProcessHeap(), 0, Buffer);
    Buffer = NULL;

    Status = QueryTokenInformation(Token, TokenSessionId, &Buffer, &Length);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(*(PULONG)Buffer == 0);
    RtlFreeHeap(RtlGetProcessHeap(), 0, Buffer);
    Buffer = NULL;

    Status = QueryTokenInformation(Token, TokenGroupsAndPrivileges, &Buffer, &Length);
    TEST_CHECK(NT_SUCCESS(Status));
    PTOKEN_GROUPS_AND_PRIVILEGES Info = Buffer;
    TEST_CHECK(Info->SidCount == 3);
    TEST_CHECK(Info->SidLength ==
	       3 * sizeof(SID_AND_ATTRIBUTES) + RtlLengthRequiredSid(1) +
	       RtlLengthRequiredSid(1) + RtlLengthRequiredSid(2));
    TEST_CHECK(Info->Sids != NULL);
    TEST_CHECK((PUCHAR)Info->Sids >= (PUCHAR)Buffer + sizeof(*Info));
    TEST_CHECK((PUCHAR)Info->Sids + Info->SidLength <= (PUCHAR)Buffer + Length);
    TEST_CHECK(RtlEqualSid(Info->Sids[0].Sid, SystemSid));
    TEST_CHECK(RtlEqualSid(Info->Sids[1].Sid, AdministratorsSid));
    TEST_CHECK(RtlEqualSid(Info->Sids[2].Sid, EveryoneSid));
    TEST_CHECK(Info->RestrictedSidCount == 0);
    TEST_CHECK(Info->RestrictedSids == NULL);
    TEST_CHECK(Info->PrivilegeCount == PrivilegeCount);
    TEST_CHECK(Info->PrivilegeLength ==
	       PrivilegeCount * sizeof(LUID_AND_ATTRIBUTES));
    TEST_CHECK(Info->Privileges ==
	       (PLUID_AND_ATTRIBUTES)((PUCHAR)Buffer + sizeof(*Info) + Info->SidLength));
    TEST_CHECK(Info->Privileges[0].Luid.LowPart == SE_MIN_WELL_KNOWN_PRIVILEGE);
    TEST_CHECK(RtlEqualLuid(&Info->AuthenticationId, &SystemLuid));
    RtlFreeHeap(RtlGetProcessHeap(), 0, Buffer);
    Buffer = NULL;

    Status = QueryTokenInformation(Token, TokenOrigin, &Buffer, &Length);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(Length == sizeof(TOKEN_ORIGIN));
    TEST_CHECK(RtlEqualLuid(
	&((PTOKEN_ORIGIN)Buffer)->OriginatingLogonSession, &SystemLuid));
    RtlFreeHeap(RtlGetProcessHeap(), 0, Buffer);
    Buffer = NULL;

    Status = QueryTokenInformation(Token, TokenSandBoxInert, &Buffer, &Length);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(*(PULONG)Buffer == 0);
    RtlFreeHeap(RtlGetProcessHeap(), 0, Buffer);
    Buffer = NULL;

    UCHAR TinyBuffer = 0xA5;
    Status = NtQueryInformationToken(Token, TokenUser, &TinyBuffer,
				     sizeof(TinyBuffer), &Length);
    TEST_CHECK(Status == STATUS_BUFFER_TOO_SMALL);
    TEST_CHECK(Length > sizeof(TinyBuffer));
    TEST_CHECK(TinyBuffer == 0xA5);

    TOKEN_TYPE QueriedTokenType = 0;
    Status = NtQueryInformationToken(Token, TokenType, &QueriedTokenType,
				     sizeof(QueriedTokenType), NULL);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(QueriedTokenType == TokenPrimary);

    TOKEN_SOURCE AccessTestSource;
    Status = NtQueryInformationToken(Token, TokenImpersonationLevel,
				     &AccessTestSource,
				     sizeof(SECURITY_IMPERSONATION_LEVEL),
				     &Length);
    TEST_CHECK(Status == STATUS_INVALID_INFO_CLASS);

    Status = NtQueryInformationToken(Token, (TOKEN_INFORMATION_CLASS)0x7fff,
				     NULL, 0, &Length);
    TEST_CHECK(Status == STATUS_INVALID_INFO_CLASS);

    Status = NtOpenProcessToken(NtCurrentProcess(), TOKEN_QUERY,
				&QueryOnlyToken);
    TEST_CHECK(NT_SUCCESS(Status));
    Status = NtQueryInformationToken(QueryOnlyToken, TokenSource,
				     &AccessTestSource,
				     sizeof(AccessTestSource), &Length);
    TEST_CHECK(Status == STATUS_ACCESS_DENIED);

    Status = STATUS_SUCCESS;
out:
    if (Buffer != NULL) {
	RtlFreeHeap(RtlGetProcessHeap(), 0, Buffer);
    }
    if (QueryOnlyToken != NULL) {
	NtClose(QueryOnlyToken);
    }
    if (Token != NULL) {
	NtClose(Token);
    }
    return Status;
}

NTSTATUS TestTokenAdjustPrivileges(VOID)
{
    NTSTATUS Status;
    HANDLE Token = NULL;
    HANDLE AdjustOnlyToken = NULL;
    PVOID Buffer = NULL;
    ULONG Length = 0;
    ULONG ReturnLength = 0;
    ULONG ExpectedPrivilegeCount = SE_MAX_WELL_KNOWN_PRIVILEGE - SE_MIN_WELL_KNOWN_PRIVILEGE + 1;
    ULONG ExpectedRequiredLength = FIELD_OFFSET(TOKEN_PRIVILEGES, Privileges) +
	ExpectedPrivilegeCount * sizeof(LUID_AND_ATTRIBUTES);
    LUID PrivilegeLuid = RtlConvertUlongToLuid(SE_IMPERSONATE_PRIVILEGE);
    LUID DebugLuid = RtlConvertUlongToLuid(SE_DEBUG_PRIVILEGE);
    TOKEN_PRIVILEGES NewState;
    TOKEN_PRIVILEGES PreviousState;
    UCHAR PreviousBuffer[1024];
    PTOKEN_PRIVILEGES LargePreviousState = (PTOKEN_PRIVILEGES)PreviousBuffer;
    BOOLEAN Present;
    ULONG Attributes;

    Status = NtOpenProcessToken(NtCurrentProcess(),
				TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &Token);
    TEST_CHECK(NT_SUCCESS(Status));

    Status = QueryTokenInformation(Token, TokenPrivileges, &Buffer, &Length);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(((PTOKEN_PRIVILEGES)Buffer)->PrivilegeCount == ExpectedPrivilegeCount);
    PLUID_AND_ATTRIBUTES Entry = FindTokenPrivilege(Buffer, SE_IMPERSONATE_PRIVILEGE);
    TEST_CHECK(Entry != NULL);
    TEST_CHECK(Entry->Attributes & SE_PRIVILEGE_ENABLED);
    RtlFreeHeap(RtlGetProcessHeap(), 0, Buffer);
    Buffer = NULL;

    Status = NtAdjustPrivilegesToken(Token, FALSE, NULL, 0, NULL, NULL);
    TEST_CHECK(Status == STATUS_INVALID_PARAMETER);

    RtlZeroMemory(&NewState, sizeof(NewState));
    NewState.PrivilegeCount = 1;
    NewState.Privileges[0].Luid = PrivilegeLuid;
    NewState.Privileges[0].Attributes = 0;
    RtlZeroMemory(&PreviousState, sizeof(PreviousState));
    ReturnLength = 0;

    Status = NtAdjustPrivilegesToken(Token, FALSE, &NewState,
				     sizeof(PreviousState), &PreviousState,
				     &ReturnLength);
    TEST_CHECK(Status == STATUS_SUCCESS);
    TEST_CHECK(ReturnLength == sizeof(PreviousState));
    TEST_CHECK(PreviousState.PrivilegeCount == 1);
    TEST_CHECK(RtlEqualLuid(&PreviousState.Privileges[0].Luid,
			    &PrivilegeLuid));
    TEST_CHECK(PreviousState.Privileges[0].Attributes & SE_PRIVILEGE_ENABLED);

    Status = QueryTokenPrivilege(Token, SE_IMPERSONATE_PRIVILEGE,
				 &Present, &Attributes);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(Present);
    TEST_CHECK(!(Attributes & SE_PRIVILEGE_ENABLED));

    NewState.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    UCHAR TinyPrevious[4];
    memset(TinyPrevious, 0xA5, sizeof(TinyPrevious));
    ReturnLength = 0;
    Status = NtAdjustPrivilegesToken(Token, FALSE, &NewState, 0,
				     (PTOKEN_PRIVILEGES)TinyPrevious, &ReturnLength);
    TEST_CHECK(Status == STATUS_INVALID_PARAMETER);
    TEST_CHECK(ReturnLength == 0);
    for (ULONG i = 0; i < sizeof(TinyPrevious); i++) {
	TEST_CHECK(TinyPrevious[i] == 0xA5);
    }
    Status = QueryTokenPrivilege(Token, SE_IMPERSONATE_PRIVILEGE,
				 &Present, &Attributes);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(Present && !(Attributes & SE_PRIVILEGE_ENABLED));

    ReturnLength = 0x12345678;
    Status = NtAdjustPrivilegesToken(Token, FALSE, &NewState,
				     sizeof(PreviousState), NULL,
				     &ReturnLength);
    TEST_CHECK(Status == STATUS_SUCCESS);
    TEST_CHECK(ReturnLength == sizeof(PreviousState));
    Status = QueryTokenPrivilege(Token, SE_IMPERSONATE_PRIVILEGE,
				 &Present, &Attributes);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(Present && (Attributes & SE_PRIVILEGE_ENABLED));

    RtlZeroMemory(&PreviousState, sizeof(PreviousState));
    ReturnLength = 0;
    Status = NtAdjustPrivilegesToken(Token, FALSE, &NewState,
				     sizeof(PreviousState), &PreviousState,
				     &ReturnLength);
    TEST_CHECK(Status == STATUS_SUCCESS);
    TEST_CHECK(PreviousState.PrivilegeCount == 0);
    TEST_CHECK(ReturnLength == FIELD_OFFSET(TOKEN_PRIVILEGES, Privileges));

    memset(&PreviousState, 0xA5, sizeof(PreviousState));
    ReturnLength = 0;
    Status = NtAdjustPrivilegesToken(Token, TRUE, NULL,
				     sizeof(PreviousState), &PreviousState,
				     &ReturnLength);
    TEST_CHECK(Status == STATUS_BUFFER_TOO_SMALL);
    TEST_CHECK(ReturnLength == ExpectedRequiredLength);
    for (ULONG i = 0; i < sizeof(PreviousState); i++) {
	TEST_CHECK(((PUCHAR)&PreviousState)[i] == 0xA5);
    }
    Status = QueryTokenPrivilege(Token, SE_IMPERSONATE_PRIVILEGE,
				 &Present, &Attributes);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(Present && (Attributes & SE_PRIVILEGE_ENABLED));

    ReturnLength = 0;
    Status = NtAdjustPrivilegesToken(Token, TRUE, NULL,
				     sizeof(PreviousBuffer),
				     LargePreviousState, &ReturnLength);
    TEST_CHECK(Status == STATUS_SUCCESS);
    TEST_CHECK(ReturnLength == ExpectedRequiredLength);
    TEST_CHECK(LargePreviousState->PrivilegeCount ==
	       ExpectedPrivilegeCount);
    for (ULONG i = 0; i < ExpectedPrivilegeCount; i++) {
	TEST_CHECK(LargePreviousState->Privileges[i].Attributes &
		   SE_PRIVILEGE_ENABLED);
    }
    Status = QueryTokenPrivilege(Token, SE_IMPERSONATE_PRIVILEGE,
				 &Present, &Attributes);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(Present && !(Attributes & SE_PRIVILEGE_ENABLED));

    Status = NtAdjustPrivilegesToken(Token, FALSE, LargePreviousState,
				     0, NULL, NULL);
    TEST_CHECK(Status == STATUS_SUCCESS);

    Status = QueryTokenInformation(Token, TokenPrivileges, &Buffer, &Length);
    TEST_CHECK(NT_SUCCESS(Status));
    PTOKEN_PRIVILEGES Privileges = Buffer;
    TEST_CHECK(Privileges->PrivilegeCount == ExpectedPrivilegeCount);
    for (ULONG i = 0; i < Privileges->PrivilegeCount; i++) {
	TEST_CHECK(Privileges->Privileges[i].Attributes &
		   SE_PRIVILEGE_ENABLED);
    }
    RtlFreeHeap(RtlGetProcessHeap(), 0, Buffer);
    Buffer = NULL;

    UCHAR NotAllStateBuffer[FIELD_OFFSET(TOKEN_PRIVILEGES, Privileges) +
			     2 * sizeof(LUID_AND_ATTRIBUTES)];
    PTOKEN_PRIVILEGES NotAllState = (PTOKEN_PRIVILEGES)NotAllStateBuffer;
    RtlZeroMemory(NotAllStateBuffer, sizeof(NotAllStateBuffer));
    NotAllState->PrivilegeCount = 2;
    PLUID_AND_ATTRIBUTES NotAllEntries = NotAllState->Privileges;
    NotAllEntries[0].Luid = PrivilegeLuid;
    NotAllEntries[1].Luid.LowPart = 0xdead;
    NotAllEntries[1].Attributes = SE_PRIVILEGE_ENABLED;
    Status = NtAdjustPrivilegesToken(Token, FALSE, NotAllState,
				     0, NULL, NULL);
    TEST_CHECK(Status == STATUS_NOT_ALL_ASSIGNED);
    Status = QueryTokenPrivilege(Token, SE_IMPERSONATE_PRIVILEGE,
				 &Present, &Attributes);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(Present && !(Attributes & SE_PRIVILEGE_ENABLED));

    RtlZeroMemory(&NewState, sizeof(NewState));
    NewState.PrivilegeCount = 1;
    NewState.Privileges[0].Luid = PrivilegeLuid;
    NewState.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    Status = NtAdjustPrivilegesToken(Token, FALSE, &NewState,
				     0, NULL, NULL);
    TEST_CHECK(Status == STATUS_SUCCESS);

    NewState.Privileges[0].Luid = DebugLuid;
    NewState.Privileges[0].Attributes = SE_PRIVILEGE_REMOVED;
    RtlZeroMemory(&PreviousState, sizeof(PreviousState));
    ReturnLength = 0;
    Status = NtAdjustPrivilegesToken(Token, FALSE, &NewState,
				     sizeof(PreviousState), &PreviousState,
				     &ReturnLength);
    TEST_CHECK(Status == STATUS_SUCCESS);
    TEST_CHECK(ReturnLength == sizeof(PreviousState));
    TEST_CHECK(PreviousState.PrivilegeCount == 1);
    TEST_CHECK(RtlEqualLuid(&PreviousState.Privileges[0].Luid, &DebugLuid));
    TEST_CHECK(PreviousState.Privileges[0].Attributes & SE_PRIVILEGE_ENABLED);
    Status = QueryTokenPrivilege(Token, SE_DEBUG_PRIVILEGE,
				 &Present, &Attributes);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(!Present);
    Status = QueryTokenInformation(Token, TokenPrivileges, &Buffer, &Length);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(((PTOKEN_PRIVILEGES)Buffer)->PrivilegeCount == ExpectedPrivilegeCount - 1);
    RtlFreeHeap(RtlGetProcessHeap(), 0, Buffer);
    Buffer = NULL;

    Status = NtOpenProcessToken(NtCurrentProcess(), TOKEN_ADJUST_PRIVILEGES,
				&AdjustOnlyToken);
    TEST_CHECK(NT_SUCCESS(Status));
    RtlZeroMemory(&NewState, sizeof(NewState));
    Status = NtAdjustPrivilegesToken(AdjustOnlyToken, FALSE, &NewState,
				     sizeof(PreviousState), &PreviousState,
				     &ReturnLength);
    TEST_CHECK(Status == STATUS_ACCESS_DENIED);
    Status = NtAdjustPrivilegesToken(AdjustOnlyToken, FALSE, &NewState,
				     0, NULL, NULL);
    TEST_CHECK(Status == STATUS_SUCCESS);

    Status = STATUS_SUCCESS;
out:
    if (Buffer != NULL) {
	RtlFreeHeap(RtlGetProcessHeap(), 0, Buffer);
    }
    if (AdjustOnlyToken != NULL) {
	NtClose(AdjustOnlyToken);
    }
    if (Token != NULL) {
	NtClose(Token);
    }
    return Status;
}

NTSTATUS TestTokenDuplicate(VOID)
{
    NTSTATUS Status;
    HANDLE Token = NULL;
    HANDLE Duplicate = NULL;
    HANDLE EffectiveToken = NULL;
    HANDLE ImpersonationToken = NULL;
    HANDLE QueryOnlyToken = NULL;
    PVOID Buffer = NULL;
    ULONG Length = 0;
    BOOLEAN Present = FALSE;
    ULONG Attributes = 0;
    LUID PrivilegeLuid = RtlConvertUlongToLuid(SE_IMPERSONATE_PRIVILEGE);
    TOKEN_PRIVILEGES NewState;

    RtlZeroMemory(&NewState, sizeof(NewState));
    NewState.PrivilegeCount = 1;
    NewState.Privileges[0].Luid = PrivilegeLuid;
    NewState.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    Status = NtOpenProcessToken(NtCurrentProcess(),
				TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ADJUST_PRIVILEGES,
				&Token);
    TEST_CHECK(NT_SUCCESS(Status));

    Status = NtAdjustPrivilegesToken(Token, FALSE, &NewState, 0, NULL, NULL);
    TEST_CHECK(NT_SUCCESS(Status));
    NewState.Privileges[0].Attributes = 0;
    Status = NtAdjustPrivilegesToken(Token, FALSE, &NewState, 0, NULL, NULL);
    TEST_CHECK(NT_SUCCESS(Status));

    Status = QueryTokenInformation(Token, TokenStatistics, &Buffer, &Length);
    TEST_CHECK(NT_SUCCESS(Status));
    PTOKEN_STATISTICS SourceStatistics = Buffer;
    LUID SourceTokenId = SourceStatistics->TokenId;
    RtlFreeHeap(RtlGetProcessHeap(), 0, Buffer);
    Buffer = NULL;

    Status = NtDuplicateToken(Token, 0, NULL, FALSE, TokenPrimary, &Duplicate);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(Duplicate != NULL);

    Status = QueryTokenInformation(Duplicate, TokenStatistics, &Buffer, &Length);
    TEST_CHECK(NT_SUCCESS(Status));
    PTOKEN_STATISTICS DuplicateStatistics = Buffer;
    TEST_CHECK(DuplicateStatistics->TokenType == TokenPrimary);
    TEST_CHECK(!RtlEqualLuid(&DuplicateStatistics->TokenId, &SourceTokenId));
    RtlFreeHeap(RtlGetProcessHeap(), 0, Buffer);
    Buffer = NULL;

    Status = QueryTokenPrivilege(Duplicate, SE_IMPERSONATE_PRIVILEGE,
				 &Present, &Attributes);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(Present && !(Attributes & SE_PRIVILEGE_ENABLED));

    NewState.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    Status = NtAdjustPrivilegesToken(Duplicate, FALSE, &NewState,
				     0, NULL, NULL);
    TEST_CHECK(NT_SUCCESS(Status));
    Status = QueryTokenPrivilege(Token, SE_IMPERSONATE_PRIVILEGE,
				 &Present, &Attributes);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(Present && !(Attributes & SE_PRIVILEGE_ENABLED));

    Status = NtClose(Duplicate);
    Duplicate = NULL;
    TEST_CHECK(NT_SUCCESS(Status));

    Status = NtDuplicateToken(Token, TOKEN_QUERY, NULL, TRUE,
			      TokenPrimary, &EffectiveToken);
    TEST_CHECK(NT_SUCCESS(Status));
    Status = QueryTokenPrivilege(EffectiveToken, SE_IMPERSONATE_PRIVILEGE,
				 &Present, &Attributes);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(!Present);
    Status = QueryTokenPrivilege(Token, SE_IMPERSONATE_PRIVILEGE,
				 &Present, &Attributes);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(Present && !(Attributes & SE_PRIVILEGE_ENABLED));

    SECURITY_QUALITY_OF_SERVICE Qos = {
	.Length = sizeof(Qos),
	.ImpersonationLevel = SecurityIdentification,
	.ContextTrackingMode = SECURITY_DYNAMIC_TRACKING,
	.EffectiveOnly = FALSE,
    };
    OBJECT_ATTRIBUTES ObjectAttributes;
    InitializeObjectAttributes(&ObjectAttributes, NULL, OBJ_INHERIT,
			       NULL, NULL);
    ObjectAttributes.SecurityQualityOfService = &Qos;
    Status = NtDuplicateToken(Token, TOKEN_QUERY | TOKEN_DUPLICATE,
			      &ObjectAttributes, FALSE, TokenImpersonation,
			      &ImpersonationToken);
    TEST_CHECK(NT_SUCCESS(Status));

    SECURITY_IMPERSONATION_LEVEL Level = SecurityAnonymous;
    Status = NtQueryInformationToken(ImpersonationToken,
				     TokenImpersonationLevel, &Level,
				     sizeof(Level), NULL);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(Level == SecurityIdentification);
    TOKEN_TYPE Type = 0;
    Status = NtQueryInformationToken(ImpersonationToken, TokenType,
				     &Type, sizeof(Type), NULL);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(Type == TokenImpersonation);

    HANDLE FailedHandle = (HANDLE)(ULONG_PTR)0xdeadbeef;
    Qos.ImpersonationLevel = SecurityImpersonation;
    Status = NtDuplicateToken(ImpersonationToken, 0, &ObjectAttributes,
			      FALSE, TokenImpersonation, &FailedHandle);
    TEST_CHECK(Status == STATUS_BAD_IMPERSONATION_LEVEL);
    TEST_CHECK(FailedHandle == (HANDLE)(ULONG_PTR)0xdeadbeef);

    Status = NtDuplicateToken(ImpersonationToken, 0, NULL, FALSE,
			      TokenPrimary, &FailedHandle);
    TEST_CHECK(Status == STATUS_BAD_IMPERSONATION_LEVEL);
    TEST_CHECK(FailedHandle == (HANDLE)(ULONG_PTR)0xdeadbeef);

    Status = NtDuplicateToken(Token, TOKEN_QUERY, NULL, FALSE,
			      (TOKEN_TYPE)0, &FailedHandle);
    TEST_CHECK(Status == STATUS_INVALID_PARAMETER);
    TEST_CHECK(FailedHandle == (HANDLE)(ULONG_PTR)0xdeadbeef);

    Qos.ImpersonationLevel = SecurityIdentification;
    Qos.Length -= 1;
    Status = NtDuplicateToken(Token, TOKEN_QUERY, &ObjectAttributes,
			      FALSE, TokenImpersonation, &FailedHandle);
    TEST_CHECK(Status == STATUS_INVALID_PARAMETER);
    TEST_CHECK(FailedHandle == (HANDLE)(ULONG_PTR)0xdeadbeef);

    Qos.Length += 1;
    Qos.ImpersonationLevel = (SECURITY_IMPERSONATION_LEVEL)4;
    Status = NtDuplicateToken(Token, TOKEN_QUERY, &ObjectAttributes,
			      FALSE, TokenImpersonation, &FailedHandle);
    TEST_CHECK(Status == STATUS_INVALID_PARAMETER);
    TEST_CHECK(FailedHandle == (HANDLE)(ULONG_PTR)0xdeadbeef);

    Qos.ImpersonationLevel = SecurityIdentification;
    ObjectAttributes.Length = 0;
    Status = NtDuplicateToken(Token, TOKEN_QUERY, &ObjectAttributes,
			      FALSE, TokenImpersonation, &FailedHandle);
    TEST_CHECK(Status == STATUS_INVALID_PARAMETER);
    TEST_CHECK(FailedHandle == (HANDLE)(ULONG_PTR)0xdeadbeef);
    ObjectAttributes.Length = sizeof(ObjectAttributes);

    Status = NtDuplicateToken(Token, SYNCHRONIZE, NULL, FALSE,
			      TokenPrimary, &FailedHandle);
    TEST_CHECK(Status == STATUS_ACCESS_DENIED);
    TEST_CHECK(FailedHandle == (HANDLE)(ULONG_PTR)0xdeadbeef);

    Status = NtOpenProcessToken(NtCurrentProcess(), TOKEN_QUERY,
				&QueryOnlyToken);
    TEST_CHECK(NT_SUCCESS(Status));
    Status = NtDuplicateToken(QueryOnlyToken, 0, NULL, FALSE,
			      TokenPrimary, &FailedHandle);
    TEST_CHECK(Status == STATUS_ACCESS_DENIED);
    TEST_CHECK(FailedHandle == (HANDLE)(ULONG_PTR)0xdeadbeef);

    Status = STATUS_SUCCESS;
out:
    if (Buffer != NULL) {
	RtlFreeHeap(RtlGetProcessHeap(), 0, Buffer);
    }
    if (QueryOnlyToken != NULL) {
	NtClose(QueryOnlyToken);
    }
    if (ImpersonationToken != NULL) {
	NtClose(ImpersonationToken);
    }
    if (EffectiveToken != NULL) {
	NtClose(EffectiveToken);
    }
    if (Duplicate != NULL) {
	NtClose(Duplicate);
    }
    if (Token != NULL) {
	NewState.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
	NtAdjustPrivilegesToken(Token, FALSE, &NewState, 0, NULL, NULL);
	NtClose(Token);
    }
    return Status;
}

NTSTATUS TestTokenImpersonateThread(VOID)
{
    NTSTATUS Status;
    HANDLE ThreadToken = NULL;
    BOOLEAN Present = FALSE;
    ULONG Attributes = 0;
    LUID PrivilegeLuid = RtlConvertUlongToLuid(SE_IMPERSONATE_PRIVILEGE);
    TOKEN_PRIVILEGES NewState;
    SECURITY_QUALITY_OF_SERVICE Qos = {
	.Length = sizeof(Qos),
	.ImpersonationLevel = SecurityImpersonation,
	.ContextTrackingMode = SECURITY_DYNAMIC_TRACKING,
	.EffectiveOnly = FALSE,
    };

    Status = NtImpersonateThread(NtCurrentThread(), NtCurrentThread(), &Qos);
    TEST_CHECK(NT_SUCCESS(Status));

    Status = NtOpenThreadToken(NtCurrentThread(),
			       TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES,
			       FALSE, &ThreadToken);
    TEST_CHECK(NT_SUCCESS(Status));

    TOKEN_TYPE Type = 0;
    Status = NtQueryInformationToken(ThreadToken, TokenType,
				     &Type, sizeof(Type), NULL);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(Type == TokenImpersonation);

    SECURITY_IMPERSONATION_LEVEL Level = SecurityAnonymous;
    Status = NtQueryInformationToken(ThreadToken, TokenImpersonationLevel,
				     &Level, sizeof(Level), NULL);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(Level == SecurityImpersonation);

    RtlZeroMemory(&NewState, sizeof(NewState));
    NewState.PrivilegeCount = 1;
    NewState.Privileges[0].Luid = PrivilegeLuid;
    Status = NtAdjustPrivilegesToken(ThreadToken, FALSE, &NewState,
				     0, NULL, NULL);
    TEST_CHECK(NT_SUCCESS(Status));
    Status = NtClose(ThreadToken);
    ThreadToken = NULL;
    TEST_CHECK(NT_SUCCESS(Status));

    Qos.EffectiveOnly = TRUE;
    Status = NtImpersonateThread(NtCurrentThread(), NtCurrentThread(), &Qos);
    TEST_CHECK(NT_SUCCESS(Status));
    Status = NtOpenThreadToken(NtCurrentThread(), TOKEN_QUERY,
			       FALSE, &ThreadToken);
    TEST_CHECK(NT_SUCCESS(Status));
    Status = QueryTokenPrivilege(ThreadToken, SE_IMPERSONATE_PRIVILEGE,
				 &Present, &Attributes);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(!Present);
    Status = NtQueryInformationToken(ThreadToken, TokenImpersonationLevel,
				     &Level, sizeof(Level), NULL);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(Level == SecurityImpersonation);
    Status = NtClose(ThreadToken);
    ThreadToken = NULL;
    TEST_CHECK(NT_SUCCESS(Status));

    Qos.EffectiveOnly = FALSE;
    Qos.ImpersonationLevel = SecurityDelegation;
    Status = NtImpersonateThread(NtCurrentThread(), NtCurrentThread(), &Qos);
    TEST_CHECK(Status == STATUS_BAD_IMPERSONATION_LEVEL);

    Qos.ImpersonationLevel = SecurityImpersonation;
    Qos.Length -= 1;
    Status = NtImpersonateThread(NtCurrentThread(), NtCurrentThread(), &Qos);
    TEST_CHECK(Status == STATUS_INVALID_PARAMETER);
    Qos.Length += 1;

    Qos.ImpersonationLevel = (SECURITY_IMPERSONATION_LEVEL)4;
    Status = NtImpersonateThread(NtCurrentThread(), NtCurrentThread(), &Qos);
    TEST_CHECK(Status == STATUS_INVALID_PARAMETER);

    Qos.ImpersonationLevel = SecurityIdentification;
    Status = NtImpersonateThread(NtCurrentThread(), NtCurrentThread(), &Qos);
    TEST_CHECK(NT_SUCCESS(Status));
    Status = NtOpenThreadToken(NtCurrentThread(), TOKEN_QUERY,
			       FALSE, &ThreadToken);
    TEST_CHECK(NT_SUCCESS(Status));
    Status = NtQueryInformationToken(ThreadToken, TokenImpersonationLevel,
				     &Level, sizeof(Level), NULL);
    TEST_CHECK(NT_SUCCESS(Status));
    TEST_CHECK(Level == SecurityIdentification);
    Status = NtClose(ThreadToken);
    ThreadToken = NULL;
    TEST_CHECK(NT_SUCCESS(Status));

    Qos.ImpersonationLevel = SecurityImpersonation;
    Status = NtImpersonateThread(NtCurrentThread(), NtCurrentThread(), &Qos);
    TEST_CHECK(Status == STATUS_BAD_IMPERSONATION_LEVEL);

    Status = STATUS_SUCCESS;
out:
    if (ThreadToken != NULL) {
	NtClose(ThreadToken);
    }
    return Status;
}
