#include "../tests.h"
#include "../../se/sepriv.h"

static PHANDLE_TABLE_ENTRY SepTestFindHandle(IN PPROCESS Process, IN HANDLE Handle)
{
    PAVL_NODE Node = AvlTreeFindNode(&Process->HandleTable.Tree, (MWORD)Handle);
    assert(Node != NULL);
    return CONTAINING_RECORD(Node, HANDLE_TABLE_ENTRY, AvlNode);
}

static PVOID SepTestDecodePointer(IN PVOID Buffer,
				  IN PVOID EncodedPointer)
{
    assert(EncodedPointer != NULL);
    return (PVOID)((ULONG_PTR)Buffer + (ULONG_PTR)EncodedPointer);
}

VOID TestSeTokenObjectLifecycle()
{
    PTOKEN Parent = NULL;
    PTOKEN Child = NULL;

    assert(NT_SUCCESS(SeCreatePrimaryToken(NULL, &Parent)));
    assert(Parent->Type == TokenPrimary);
    assert(!ObObjectIsPermanent(Parent));
    assert(ObGetObjectRefCount(Parent) == 1);
    assert(NT_SUCCESS(SeCreatePrimaryToken(Parent, &Child)));
    assert(Child->Type == TokenPrimary);
    assert(Child != Parent);
    assert(!ObObjectIsPermanent(Child));
    assert(ObGetObjectRefCount(Child) == 1);

    ObDereferenceObject(Child);
    ObDereferenceObject(Parent);
}

VOID TestSeTokenOpenHandle()
{
    PTOKEN Token = NULL;
    assert(NT_SUCCESS(SeCreateImpersonationToken(SecurityImpersonation, &Token)));
    assert(!ObObjectIsPermanent(Token));
    assert(ObGetObjectRefCount(Token) == 1);

    PROCESS CallerProcess = {};
    ObInitializeHandleTable(&CallerProcess.HandleTable);
    CallerProcess.PrimaryToken = Token;
    UNUSED THREAD CallerThread = {
	.Process = &CallerProcess,
    };

    HANDLE Handle = NULL;
    assert(NT_SUCCESS(
	SepOpenToken(&CallerThread, Token, GENERIC_READ, FALSE, OBJ_INHERIT, &Handle)));
    assert(Handle != NULL);

    PHANDLE_TABLE_ENTRY Entry = SepTestFindHandle(&CallerProcess, Handle);
    assert(Entry->GrantedAccess == TOKEN_READ);
    assert(Entry->HandleAttributes == OBJ_INHERIT);

    POBJECT Lookup = NULL;
    assert(NT_SUCCESS(ObReferenceObjectByHandle(&CallerThread, Handle, TOKEN_QUERY,
						OBJECT_TYPE_TOKEN, &Lookup)));
    assert(Lookup == Token);
    ObDereferenceObject(Lookup);

    assert(ObReferenceObjectByHandle(&CallerThread, Handle, TOKEN_DUPLICATE,
				     OBJECT_TYPE_TOKEN, &Lookup) == STATUS_ACCESS_DENIED);
    assert(Lookup == NULL);
    ObRemoveHandle(Entry);

    Handle = NULL;
    assert(NT_SUCCESS(
	SepOpenToken(&CallerThread, Token, MAXIMUM_ALLOWED, FALSE, 0, &Handle)));
    Entry = SepTestFindHandle(&CallerProcess, Handle);
    assert(Entry->GrantedAccess == (ACCESS_MASK)TOKEN_ALL_ACCESS);
    ObRemoveHandle(Entry);

    UNUSED THREAD TargetThread = {
	.Process = &CallerProcess,
	.ImpersonationToken = Token,
    };
    Handle = NULL;
    assert(NT_SUCCESS(SepOpenThreadTokenObject(&CallerThread, &TargetThread, TOKEN_QUERY,
					       TRUE, 0, &Handle)));
    Entry = SepTestFindHandle(&CallerProcess, Handle);
    assert(Entry->GrantedAccess == TOKEN_QUERY);
    ObRemoveHandle(Entry);

    UNUSED THREAD NoTokenThread = {
	.Process = &CallerProcess,
    };
    UNUSED HANDLE InvalidHandle = (HANDLE)(ULONG_PTR)0xdeadbeef;
    assert(SepOpenThreadTokenObject(&CallerThread, &NoTokenThread, TOKEN_QUERY, FALSE, 0,
				    &InvalidHandle) == STATUS_NO_TOKEN);
    assert(InvalidHandle == (HANDLE)(ULONG_PTR)0xdeadbeef);
    assert(SepOpenToken(&CallerThread, Token, TOKEN_QUERY, FALSE, OBJ_CASE_INSENSITIVE,
			&InvalidHandle) == STATUS_INVALID_PARAMETER);
    assert(InvalidHandle == (HANDLE)(ULONG_PTR)0xdeadbeef);
    assert(SepOpenToken(&CallerThread, Token, TOKEN_QUERY | SYNCHRONIZE, FALSE, 0,
			&InvalidHandle) == STATUS_ACCESS_DENIED);
    assert(InvalidHandle == (HANDLE)(ULONG_PTR)0xdeadbeef);

    assert(!CallerProcess.HandleTable.Tree.BalancedRoot);
    assert(ObGetObjectRefCount(Token) == 1);
    CallerProcess.PrimaryToken = NULL;
    ObDereferenceObject(Token);
}

VOID TestSeTokenQueryInfo()
{
    PTOKEN Token = NULL;
    assert(NT_SUCCESS(SeCreatePrimaryToken(NULL, &Token)));

    UCHAR Buffer[2048];
    ULONG RequiredLength = 0;
    ULONG ReturnLength = 0;
    ULONG BufferLength = 0;
    NTSTATUS Status;
    LUID SystemLuid = SYSTEM_LUID;

    Status = SepQueryTokenInformation(Token, TokenUser, NULL, 0,
				      &RequiredLength);
    assert(Status == STATUS_BUFFER_TOO_SMALL);
    assert(RequiredLength == sizeof(TOKEN_USER) +
	   RtlLengthRequiredSid(1));

    memset(Buffer, 0xA5, sizeof(Buffer));
    Status = SepQueryTokenInformation(Token, TokenUser, Buffer,
				      RequiredLength - 1, &ReturnLength);
    assert(Status == STATUS_BUFFER_TOO_SMALL);
    assert(ReturnLength == RequiredLength);
    for (ULONG i = 0; i < RequiredLength - 1; i++) {
	assert(Buffer[i] == 0xA5);
    }

    memset(Buffer, 0, sizeof(Buffer));
    Status = SepQueryTokenInformation(Token, TokenUser, Buffer,
				      sizeof(Buffer), &ReturnLength);
    assert(NT_SUCCESS(Status));
    assert(ReturnLength == RequiredLength);
    PTOKEN_USER User = (PTOKEN_USER)Buffer;
    PSID UserSid = SepTestDecodePointer(Buffer, User->User.Sid);

    SID_IDENTIFIER_AUTHORITY NtAuthority = SECURITY_NT_AUTHORITY;
    SID_IDENTIFIER_AUTHORITY WorldAuthority = SECURITY_WORLD_SID_AUTHORITY;
    UCHAR ExpectedSidBuffer[SECURITY_MAX_SID_SIZE];
    PSID ExpectedSid = (PSID)ExpectedSidBuffer;
    assert(NT_SUCCESS(RtlInitializeSid(ExpectedSid, &NtAuthority, 1)));
    *RtlSubAuthoritySid(ExpectedSid, 0) = SECURITY_LOCAL_SYSTEM_RID;
    assert(RtlEqualSid(UserSid, ExpectedSid));

    Status = SepQueryTokenInformation(Token, TokenGroups, Buffer,
				      sizeof(Buffer), &ReturnLength);
    assert(NT_SUCCESS(Status));
    PTOKEN_GROUPS Groups = (PTOKEN_GROUPS)Buffer;
    assert(Groups->GroupCount == 2);
    assert(ReturnLength == FIELD_OFFSET(TOKEN_GROUPS, Groups) +
	   Groups->GroupCount * sizeof(SID_AND_ATTRIBUTES) +
	   2 * RtlLengthRequiredSid(1) + RtlLengthRequiredSid(2));

    UCHAR AdministratorsSidBuffer[SECURITY_MAX_SID_SIZE];
    PSID AdministratorsSid = (PSID)AdministratorsSidBuffer;
    assert(NT_SUCCESS(RtlInitializeSid(AdministratorsSid, &NtAuthority, 2)));
    *RtlSubAuthoritySid(AdministratorsSid, 0) =
	SECURITY_BUILTIN_DOMAIN_RID;
    *RtlSubAuthoritySid(AdministratorsSid, 1) = DOMAIN_ALIAS_RID_ADMINS;
    PSID Group0Sid = SepTestDecodePointer(Buffer, Groups->Groups[0].Sid);
    assert(RtlEqualSid(Group0Sid, AdministratorsSid));
    assert(Groups->Groups[0].Attributes & SE_GROUP_ENABLED);

    UCHAR EveryoneSidBuffer[SECURITY_MAX_SID_SIZE];
    PSID EveryoneSid = (PSID)EveryoneSidBuffer;
    assert(NT_SUCCESS(RtlInitializeSid(EveryoneSid, &WorldAuthority, 1)));
    *RtlSubAuthoritySid(EveryoneSid, 0) = SECURITY_WORLD_RID;
    PSID_AND_ATTRIBUTES GroupEntries = Groups->Groups;
    PSID Group1Sid = SepTestDecodePointer(Buffer, GroupEntries[1].Sid);
    assert(RtlEqualSid(Group1Sid, EveryoneSid));
    assert(GroupEntries[1].Attributes & SE_GROUP_ENABLED);

    ULONG PrivilegeCount = SE_MAX_WELL_KNOWN_PRIVILEGE -
	SE_MIN_WELL_KNOWN_PRIVILEGE + 1;
    memset(Buffer, 0, sizeof(Buffer));
    Status = SepQueryTokenInformation(Token, TokenPrivileges, Buffer,
				      sizeof(Buffer), &ReturnLength);
    assert(NT_SUCCESS(Status));
    PTOKEN_PRIVILEGES Privileges = (PTOKEN_PRIVILEGES)Buffer;
    assert(Privileges->PrivilegeCount == PrivilegeCount);
    assert(ReturnLength == FIELD_OFFSET(TOKEN_PRIVILEGES, Privileges) +
	   PrivilegeCount * sizeof(LUID_AND_ATTRIBUTES));
    assert(Privileges->Privileges[0].Luid.LowPart ==
	   SE_MIN_WELL_KNOWN_PRIVILEGE);
    assert(Privileges->Privileges[PrivilegeCount - 1].Luid.LowPart ==
	   SE_MAX_WELL_KNOWN_PRIVILEGE);
    assert(Privileges->Privileges[0].Attributes & SE_PRIVILEGE_ENABLED);

    Status = SepQueryTokenInformation(Token, TokenStatistics, Buffer,
				      sizeof(Buffer), &ReturnLength);
    assert(NT_SUCCESS(Status));
    PTOKEN_STATISTICS Statistics = (PTOKEN_STATISTICS)Buffer;
    assert(Statistics->TokenId.LowPart != 0);
    assert(RtlEqualLuid(&Statistics->AuthenticationId, &SystemLuid));
    assert(Statistics->TokenType == TokenPrimary);
    assert(Statistics->GroupCount == 2);
    assert(Statistics->PrivilegeCount == PrivilegeCount);

    Status = SepQueryTokenInformation(Token, TokenSource, Buffer,
				      sizeof(Buffer), &ReturnLength);
    assert(NT_SUCCESS(Status));
    PTOKEN_SOURCE Source = (PTOKEN_SOURCE)Buffer;
    assert(memcmp(Source->SourceName, "*SYSTEM*", TOKEN_SOURCE_LENGTH) == 0);

    Status = SepQueryTokenInformation(Token, TokenGroupsAndPrivileges, Buffer,
				      sizeof(Buffer), &ReturnLength);
    assert(NT_SUCCESS(Status));
    PTOKEN_GROUPS_AND_PRIVILEGES Info = (PTOKEN_GROUPS_AND_PRIVILEGES)Buffer;
    assert(Info->SidCount == 3);
    assert(Info->RestrictedSidCount == 0);
    assert(Info->RestrictedSids == NULL);
    assert(Info->PrivilegeCount == PrivilegeCount);
    PSID_AND_ATTRIBUTES Sids = SepTestDecodePointer(Buffer, Info->Sids);
    assert(RtlEqualSid(SepTestDecodePointer(Buffer, Sids[0].Sid),
		       ExpectedSid));
    assert(RtlEqualSid(SepTestDecodePointer(Buffer, Sids[1].Sid),
		       AdministratorsSid));
    assert(RtlEqualSid(SepTestDecodePointer(Buffer, Sids[2].Sid),
		       EveryoneSid));
    assert(SepTestDecodePointer(Buffer, Info->Privileges) ==
	   (PVOID)(Buffer + sizeof(TOKEN_GROUPS_AND_PRIVILEGES) +
		   Info->SidLength));

    Status = SepQueryTokenInformation(Token, TokenDefaultDacl, Buffer,
				      sizeof(Buffer), &ReturnLength);
    assert(NT_SUCCESS(Status));
    assert(((PTOKEN_DEFAULT_DACL)Buffer)->DefaultDacl == NULL);

    Status = SepQueryTokenInformation(Token, TokenSessionId, Buffer,
				      sizeof(Buffer), &ReturnLength);
    assert(NT_SUCCESS(Status));
    assert(*(PULONG)Buffer == 0);

    Status = SepQueryTokenInformation(Token, TokenSandBoxInert, Buffer,
				      sizeof(Buffer), &ReturnLength);
    assert(NT_SUCCESS(Status));
    assert(*(PULONG)Buffer == 0);

    Status = SepQueryTokenInformation(Token, TokenOrigin, Buffer,
				      sizeof(Buffer), &ReturnLength);
    assert(NT_SUCCESS(Status));
    assert(RtlEqualLuid(
	&((PTOKEN_ORIGIN)Buffer)->OriginatingLogonSession, &SystemLuid));

    Status = SepQueryTokenInformation(Token, TokenImpersonationLevel, Buffer,
				      sizeof(Buffer), &BufferLength);
    assert(Status == STATUS_INVALID_INFO_CLASS);
    Status = SepQueryTokenInformation(Token, (TOKEN_INFORMATION_CLASS)0x7fff,
				      Buffer, sizeof(Buffer), &BufferLength);
    assert(Status == STATUS_INVALID_INFO_CLASS);

    ObDereferenceObject(Token);
}
