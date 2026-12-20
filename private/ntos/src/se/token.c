#include "sepriv.h"

typedef struct _TOKEN_CREATE_CONTEXT {
    TOKEN_TYPE Type;
    SECURITY_IMPERSONATION_LEVEL ImpersonationLevel;
    PTOKEN SourceToken;
    BOOLEAN EffectiveOnly;
} TOKEN_CREATE_CONTEXT, *PTOKEN_CREATE_CONTEXT;

#define SEP_TOKEN_TAG	EX_POOL_TAG('n', 't', 's', 't')

static PTOKEN SepSystemToken;
static volatile LONG SepNextTokenId;

static ULONG SepAllocateTokenId()
{
    return ++SepNextTokenId;
}

static VOID SepMakeTokenTemporary(IN PTOKEN Token)
{
    /*
     * ObCreateObject installs the sole reference as a permanent reference.
     * For tokens, transfer that reference to the owning process or caller by
     * clearing the permanent flag without dropping the reference count.
     */
    ObClearPermanentFlag(Token);
}

static NTSTATUS SepInitializeTokenSid(IN OUT PSEP_TOKEN_SID TokenSid,
				      IN PSID_IDENTIFIER_AUTHORITY Authority,
				      IN ULONG SubAuthorityCount,
				      IN const ULONG *SubAuthorities)
{
    if (SubAuthorityCount > SID_MAX_SUB_AUTHORITIES) {
	return STATUS_INVALID_SID;
    }
    RET_ERR(RtlInitializeSid((PSID)TokenSid->Sid, Authority,
			     (UCHAR)SubAuthorityCount));
    for (ULONG i = 0; i < SubAuthorityCount; i++) {
	*RtlSubAuthoritySid((PSID)TokenSid->Sid, i) = SubAuthorities[i];
    }
    TokenSid->Length = RtlLengthSid((PSID)TokenSid->Sid);
    return STATUS_SUCCESS;
}

static NTSTATUS SepCopyTokenSidArray(OUT PSEP_TOKEN_SID *Dest,
				     OUT PULONG DestCount,
				     IN PSEP_TOKEN_SID Src,
				     IN ULONG Count,
				     IN BOOLEAN EffectiveOnly)
{
    *Dest = NULL;
    *DestCount = 0;
    ULONG CopyCount = 0;
    if (EffectiveOnly) {
	for (ULONG i = 0; i < Count; i++) {
	    if (Src[i].Attributes & (SE_GROUP_ENABLED | SE_GROUP_INTEGRITY)) {
		CopyCount++;
	    }
	}
    } else {
	CopyCount = Count;
    }
    if (CopyCount == 0) {
	return STATUS_SUCCESS;
    }
    PSEP_TOKEN_SID Copy = ExAllocatePoolWithTag(CopyCount * sizeof(*Copy),
						SEP_TOKEN_TAG);
    if (Copy == NULL) {
	return STATUS_NO_MEMORY;
    }
    if (!EffectiveOnly) {
	RtlCopyMemory(Copy, Src, CopyCount * sizeof(*Copy));
    } else {
	ULONG Destination = 0;
	for (ULONG i = 0; i < Count; i++) {
	    if (Src[i].Attributes & (SE_GROUP_ENABLED | SE_GROUP_INTEGRITY)) {
		Copy[Destination++] = Src[i];
	    }
	}
    }
    *Dest = Copy;
    *DestCount = CopyCount;
    return STATUS_SUCCESS;
}

static NTSTATUS SepCopyTokenPrivileges(OUT PLUID_AND_ATTRIBUTES *Dest,
				       OUT PULONG DestCount,
				       IN PLUID_AND_ATTRIBUTES Src,
				       IN ULONG Count,
				       IN BOOLEAN EffectiveOnly)
{
    *Dest = NULL;
    *DestCount = 0;
    ULONG CopyCount = 0;
    if (EffectiveOnly) {
	for (ULONG i = 0; i < Count; i++) {
	    if (Src[i].Attributes & SE_PRIVILEGE_ENABLED) {
		CopyCount++;
	    }
	}
    } else {
	CopyCount = Count;
    }
    if (CopyCount == 0) {
	return STATUS_SUCCESS;
    }
    PLUID_AND_ATTRIBUTES Copy = ExAllocatePoolWithTag(
	CopyCount * sizeof(*Copy), SEP_TOKEN_TAG);
    if (Copy == NULL) {
	return STATUS_NO_MEMORY;
    }
    if (!EffectiveOnly) {
	RtlCopyMemory(Copy, Src, CopyCount * sizeof(*Copy));
    } else {
	ULONG Destination = 0;
	for (ULONG i = 0; i < Count; i++) {
	    if (Src[i].Attributes & SE_PRIVILEGE_ENABLED) {
		Copy[Destination++] = Src[i];
	    }
	}
    }
    *Dest = Copy;
    *DestCount = CopyCount;
    return STATUS_SUCCESS;
}

static NTSTATUS SepCopyTokenDefaultDacl(OUT PACL *Dest,
					IN OPTIONAL PACL Src)
{
    *Dest = NULL;
    if (Src == NULL) {
	return STATUS_SUCCESS;
    }
    PACL Copy = ExAllocatePoolWithTag(Src->AclSize, SEP_TOKEN_TAG);
    if (Copy == NULL) {
	return STATUS_NO_MEMORY;
    }
    RtlCopyMemory(Copy, Src, Src->AclSize);
    *Dest = Copy;
    return STATUS_SUCCESS;
}

static NTSTATUS SepInitializeSystemToken(IN OUT PTOKEN Token)
{
    SID_IDENTIFIER_AUTHORITY NtAuthority = SECURITY_NT_AUTHORITY;
    SID_IDENTIFIER_AUTHORITY WorldAuthority = SECURITY_WORLD_SID_AUTHORITY;
    ULONG LocalSystemSubAuthority[] = { SECURITY_LOCAL_SYSTEM_RID };
    ULONG AdministratorsSubAuthorities[] = {
	SECURITY_BUILTIN_DOMAIN_RID,
	DOMAIN_ALIAS_RID_ADMINS,
    };
    ULONG EveryoneSubAuthority[] = { SECURITY_WORLD_RID };
    LUID SystemLuid = SYSTEM_LUID;
    ULONG PrivilegeCount = SE_MAX_WELL_KNOWN_PRIVILEGE - SE_MIN_WELL_KNOWN_PRIVILEGE + 1;

    Token->TokenId.LowPart = SepAllocateTokenId();
    Token->TokenId.HighPart = 0;
    Token->AuthenticationId = SystemLuid;
    Token->ModifiedId.LowPart = SepAllocateTokenId();
    Token->ModifiedId.HighPart = 0;
    Token->OriginatingLogonSession = SystemLuid;
    Token->ExpirationTime.QuadPart = 0;

    RtlCopyMemory(Token->Source.SourceName, "*SYSTEM*", TOKEN_SOURCE_LENGTH);
    Token->Source.SourceIdentifier = SystemLuid;

    RET_ERR(SepInitializeTokenSid(&Token->User, &NtAuthority,
				  ARRAYSIZE(LocalSystemSubAuthority),
				  LocalSystemSubAuthority));
    Token->Owner = Token->User;
    Token->PrimaryGroup = Token->User;

    Token->Groups = ExAllocatePoolWithTag(2 * sizeof(*Token->Groups),
					  SEP_TOKEN_TAG);
    if (Token->Groups == NULL) {
	return STATUS_NO_MEMORY;
    }
    Token->GroupCount = 2;
    RET_ERR(SepInitializeTokenSid(&Token->Groups[0], &NtAuthority,
				  ARRAYSIZE(AdministratorsSubAuthorities),
				  AdministratorsSubAuthorities));
    Token->Groups[0].Attributes = SE_GROUP_MANDATORY |
	SE_GROUP_ENABLED_BY_DEFAULT | SE_GROUP_ENABLED;
    RET_ERR(SepInitializeTokenSid(&Token->Groups[1], &WorldAuthority,
				  ARRAYSIZE(EveryoneSubAuthority),
				  EveryoneSubAuthority));
    Token->Groups[1].Attributes = SE_GROUP_MANDATORY |
	SE_GROUP_ENABLED_BY_DEFAULT | SE_GROUP_ENABLED;

    Token->Privileges = ExAllocatePoolWithTag(PrivilegeCount * sizeof(*Token->Privileges),
					      SEP_TOKEN_TAG);
    if (Token->Privileges == NULL) {
	return STATUS_NO_MEMORY;
    }
    Token->PrivilegeCount = PrivilegeCount;
    for (ULONG i = 0; i < PrivilegeCount; i++) {
	Token->Privileges[i].Luid.LowPart =
	    SE_MIN_WELL_KNOWN_PRIVILEGE + i;
	Token->Privileges[i].Luid.HighPart = 0;
	Token->Privileges[i].Attributes = SE_PRIVILEGE_ENABLED;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS SepCopyTokenIdentity(IN OUT PTOKEN Token,
				     IN PTOKEN Source,
				     IN BOOLEAN EffectiveOnly)
{
    Token->TokenId.LowPart = SepAllocateTokenId();
    Token->TokenId.HighPart = 0;
    Token->AuthenticationId = Source->AuthenticationId;
    Token->ModifiedId.LowPart = SepAllocateTokenId();
    Token->ModifiedId.HighPart = 0;
    Token->OriginatingLogonSession = Source->OriginatingLogonSession;
    Token->ExpirationTime = Source->ExpirationTime;
    Token->Source = Source->Source;
    Token->SessionId = Source->SessionId;
    Token->Flags = Source->Flags;
    Token->DynamicCharged = Source->DynamicCharged;
    Token->DynamicAvailable = Source->DynamicAvailable;
    Token->User = Source->User;
    Token->Owner = Source->Owner;
    Token->PrimaryGroup = Source->PrimaryGroup;

    RET_ERR(SepCopyTokenSidArray(&Token->Groups, &Token->GroupCount,
				 Source->Groups, Source->GroupCount,
				 EffectiveOnly));
    RET_ERR(SepCopyTokenSidArray(&Token->RestrictedSids,
				 &Token->RestrictedSidCount,
				 Source->RestrictedSids,
				 Source->RestrictedSidCount, FALSE));
    RET_ERR(SepCopyTokenPrivileges(&Token->Privileges,
				   &Token->PrivilegeCount,
				   Source->Privileges,
				   Source->PrivilegeCount,
				   EffectiveOnly));
    return SepCopyTokenDefaultDacl(&Token->DefaultDacl, Source->DefaultDacl);
}

static NTSTATUS SepTokenObjectCreateProc(IN POBJECT Object,
					 IN PVOID CreaCtx)
{
    PTOKEN Token = (PTOKEN)Object;
    PTOKEN_CREATE_CONTEXT Ctx = (PTOKEN_CREATE_CONTEXT)CreaCtx;
    if (Ctx == NULL) {
	return STATUS_INVALID_PARAMETER;
    }
    if (Ctx->Type == TokenPrimary) {
	Token->ImpersonationLevel = SecurityAnonymous;
    } else if (Ctx->Type == TokenImpersonation) {
	if (!VALID_IMPERSONATION_LEVEL(Ctx->ImpersonationLevel)) {
	    return STATUS_INVALID_PARAMETER;
	}
	Token->ImpersonationLevel = Ctx->ImpersonationLevel;
    } else {
	return STATUS_INVALID_PARAMETER;
    }
    Token->Type = Ctx->Type;
    if (Ctx->SourceToken != NULL) {
	return SepCopyTokenIdentity(Token, Ctx->SourceToken,
				    Ctx->EffectiveOnly);
    }
    return SepInitializeSystemToken(Token);
}

static VOID SepTokenObjectDeleteProc(IN POBJECT Object)
{
    assert(ObObjectIsType(Object, OBJECT_TYPE_TOKEN));
    PTOKEN Token = (PTOKEN)Object;
    if (Token->Groups != NULL) {
	ExFreePoolWithTag(Token->Groups, SEP_TOKEN_TAG);
    }
    if (Token->RestrictedSids != NULL) {
	ExFreePoolWithTag(Token->RestrictedSids, SEP_TOKEN_TAG);
    }
    if (Token->Privileges != NULL) {
	ExFreePoolWithTag(Token->Privileges, SEP_TOKEN_TAG);
    }
    if (Token->DefaultDacl != NULL) {
	ExFreePoolWithTag(Token->DefaultDacl, SEP_TOKEN_TAG);
    }
}

static NTSTATUS SepCreateTokenType()
{
    OBJECT_TYPE_INITIALIZER TypeInfo = {
	.CreateProc = SepTokenObjectCreateProc,
	.ParseProc = NULL,
	.OpenProc = NULL,
	.CloseProc = NULL,
	.InsertProc = NULL,
	.RemoveProc = NULL,
	.QueryNameProc = NULL,
	.DeleteProc = SepTokenObjectDeleteProc,
    };
    return ObCreateObjectType(OBJECT_TYPE_TOKEN, "Token", sizeof(TOKEN), TypeInfo);
}

NTSTATUS SeInitSystemPhase0()
{
    RET_ERR(SepCreateTokenType());
    TOKEN_CREATE_CONTEXT Ctx = {
	.Type = TokenPrimary,
	.ImpersonationLevel = SecurityAnonymous,
    };
    RET_ERR(ObCreateObject(OBJECT_TYPE_TOKEN, (POBJECT *)&SepSystemToken, &Ctx));
    return STATUS_SUCCESS;
}

NTSTATUS SeCreatePrimaryToken(IN OPTIONAL PTOKEN ParentToken,
			      OUT PTOKEN *Token)
{
    assert(Token != NULL);
    *Token = NULL;
    if (SepSystemToken == NULL) {
	return STATUS_NTOS_BUG;
    }
    if (ParentToken != NULL && ParentToken->Type != TokenPrimary) {
	return STATUS_BAD_TOKEN_TYPE;
    }
    TOKEN_CREATE_CONTEXT Ctx = {
	.Type = TokenPrimary,
	.ImpersonationLevel = SecurityAnonymous,
	.SourceToken = ParentToken ? ParentToken : SepSystemToken,
    };
    NTSTATUS Status = ObCreateObject(OBJECT_TYPE_TOKEN, (POBJECT *)Token, &Ctx);
    if (NT_SUCCESS(Status)) {
	SepMakeTokenTemporary(*Token);
    }
    return Status;
}

NTSTATUS SeCreateImpersonationToken(IN SECURITY_IMPERSONATION_LEVEL Level,
				    OUT PTOKEN *Token)
{
    assert(Token != NULL);
    *Token = NULL;
    if (SepSystemToken == NULL) {
	return STATUS_NTOS_BUG;
    }
    TOKEN_CREATE_CONTEXT Ctx = {
	.Type = TokenImpersonation,
	.ImpersonationLevel = Level,
	.SourceToken = SepSystemToken,
    };
    NTSTATUS Status = ObCreateObject(OBJECT_TYPE_TOKEN, (POBJECT *)Token, &Ctx);
    if (NT_SUCCESS(Status)) {
	SepMakeTokenTemporary(*Token);
    }
    return Status;
}

static ACCESS_MASK SepMapGenericTokenAccess(IN ACCESS_MASK DesiredAccess)
{
    if (DesiredAccess & MAXIMUM_ALLOWED) {
	return (ACCESS_MASK)TOKEN_ALL_ACCESS;
    }
    ACCESS_MASK Access = DesiredAccess &
	~(GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL);
    if (DesiredAccess & GENERIC_READ) {
	Access |= TOKEN_READ;
    }
    if (DesiredAccess & GENERIC_WRITE) {
	Access |= TOKEN_WRITE;
    }
    if (DesiredAccess & GENERIC_EXECUTE) {
	Access |= TOKEN_EXECUTE;
    }
    if (DesiredAccess & GENERIC_ALL) {
	Access |= TOKEN_ALL_ACCESS;
    }
    return Access;
}

static PTOKEN SepSelectSubjectToken(IN PTHREAD Caller,
				    IN BOOLEAN OpenAsSelf)
{
    if (!OpenAsSelf && Caller->ImpersonationToken != NULL) {
	return Caller->ImpersonationToken;
    }
    return Caller->Process->PrimaryToken;
}

static NTSTATUS SepCheckTokenAccess(IN PTOKEN Token,
				    IN PTOKEN SubjectToken,
				    IN ACCESS_MASK DesiredAccess,
				    OUT ACCESS_MASK *GrantedAccess)
{
    assert(Token != NULL);
    assert(GrantedAccess != NULL);
    /*
     * TODO: Evaluate the token DACL against SubjectToken once security
     * descriptors and access checks are implemented. Until then all valid
     * token access rights are granted once the caller has obtained the
     * process or thread handle with the required query right.
     */
    UNREFERENCED_PARAMETER(SubjectToken);
    ACCESS_MASK Access = SepMapGenericTokenAccess(DesiredAccess);
    if (Access & ~((ACCESS_MASK)TOKEN_ALL_ACCESS)) {
	return STATUS_ACCESS_DENIED;
    }
    *GrantedAccess = Access;
    return STATUS_SUCCESS;
}

NTSTATUS SepOpenToken(IN PTHREAD Caller,
		      IN PTOKEN Token,
		      IN ACCESS_MASK DesiredAccess,
		      IN BOOLEAN OpenAsSelf,
		      IN ULONG HandleAttributes,
		      OUT HANDLE *TokenHandle)
{
    assert(Caller != NULL);
    assert(Caller->Process != NULL);
    assert(Token != NULL);
    assert(TokenHandle != NULL);
    if (HandleAttributes & ~SE_VALID_TOKEN_HANDLE_ATTRIBUTES) {
	return STATUS_INVALID_PARAMETER;
    }
    PTOKEN SubjectToken = SepSelectSubjectToken(Caller, OpenAsSelf);
    ACCESS_MASK GrantedAccess = 0;
    RET_ERR(SepCheckTokenAccess(Token, SubjectToken, DesiredAccess, &GrantedAccess));

    ObReferenceObjectByPointer(Token);
    NTSTATUS Status = ObCreateHandle(Caller->Process, Token, GrantedAccess,
				     HandleAttributes, FALSE, TokenHandle, NULL);
    ObDereferenceObject(Token);
    return Status;
}

static NTSTATUS SepOpenProcessToken(IN PTHREAD Caller,
				    IN HANDLE ProcessHandle,
				    IN ACCESS_MASK DesiredAccess,
				    IN ULONG HandleAttributes,
				    OUT HANDLE *TokenHandle)
{
    PPROCESS Process = NULL;
    RET_ERR(ObReferenceObjectByHandle(Caller, ProcessHandle, PROCESS_QUERY_INFORMATION,
				      OBJECT_TYPE_PROCESS, (POBJECT *)&Process, NULL));
    NTSTATUS Status = STATUS_NO_TOKEN;
    PTOKEN Token = Process->PrimaryToken;
    if (Token != NULL) {
	if (Token->Type == TokenPrimary) {
	    Status = SepOpenToken(Caller, Token, DesiredAccess, FALSE,
				  HandleAttributes, TokenHandle);
	} else {
	    Status = STATUS_BAD_TOKEN_TYPE;
	}
    }
    ObDereferenceObject(Process);
    return Status;
}

NTSTATUS SepOpenThreadTokenObject(IN PTHREAD Caller,
				  IN PTHREAD TargetThread,
				  IN ACCESS_MASK DesiredAccess,
				  IN BOOLEAN OpenAsSelf,
				  IN ULONG HandleAttributes,
				  OUT HANDLE *TokenHandle)
{
    assert(Caller != NULL);
    assert(TargetThread != NULL);
    assert(TokenHandle != NULL);
    PTOKEN Token = TargetThread->ImpersonationToken;
    if (Token == NULL) {
	return STATUS_NO_TOKEN;
    }
    if (Token->Type != TokenImpersonation) {
	return STATUS_BAD_TOKEN_TYPE;
    }
    return SepOpenToken(Caller, Token, DesiredAccess, !!OpenAsSelf,
			HandleAttributes, TokenHandle);
}

static NTSTATUS SepOpenThreadToken(IN PTHREAD Caller,
				   IN HANDLE ThreadHandle,
				   IN ACCESS_MASK DesiredAccess,
				   IN BOOLEAN OpenAsSelf,
				   IN ULONG HandleAttributes,
				   OUT HANDLE *TokenHandle)
{
    PTHREAD TargetThread = NULL;
    RET_ERR(ObReferenceObjectByHandle(Caller, ThreadHandle, THREAD_QUERY_INFORMATION,
				      OBJECT_TYPE_THREAD, (POBJECT *)&TargetThread,
				      NULL));
    NTSTATUS Status = SepOpenThreadTokenObject(Caller, TargetThread, DesiredAccess,
					       OpenAsSelf, HandleAttributes,
					       TokenHandle);
    ObDereferenceObject(TargetThread);
    return Status;
}

NTSTATUS NtOpenProcessToken(IN ASYNC_STATE AsyncState,
                            IN HANDLE ProcessHandle,
                            IN ACCESS_MASK DesiredAccess,
                            OUT HANDLE *TokenHandle)
{
    PTHREAD Thread = AsyncState.AsyncContext->Thread;
    assert(Thread != NULL);
    return SepOpenProcessToken(Thread, ProcessHandle, DesiredAccess, 0, TokenHandle);
}

NTSTATUS NtOpenProcessTokenEx(IN ASYNC_STATE AsyncState,
                              IN HANDLE ProcessHandle,
                              IN ACCESS_MASK DesiredAccess,
                              IN ULONG HandleAttributes,
                              OUT HANDLE *TokenHandle)
{
    PTHREAD Thread = AsyncState.AsyncContext->Thread;
    assert(Thread != NULL);
    return SepOpenProcessToken(Thread, ProcessHandle, DesiredAccess,
			       HandleAttributes, TokenHandle);
}

NTSTATUS NtOpenThreadToken(IN ASYNC_STATE AsyncState,
                           IN HANDLE ThreadHandle,
                           IN ACCESS_MASK DesiredAccess,
                           IN BOOLEAN OpenAsSelf,
                           OUT HANDLE *TokenHandle)
{
    PTHREAD Thread = AsyncState.AsyncContext->Thread;
    assert(Thread != NULL);
    return SepOpenThreadToken(Thread, ThreadHandle, DesiredAccess, OpenAsSelf, 0,
			      TokenHandle);
}

NTSTATUS NtOpenThreadTokenEx(IN ASYNC_STATE AsyncState,
                             IN HANDLE ThreadHandle,
                             IN ACCESS_MASK DesiredAccess,
                             IN BOOLEAN OpenAsSelf,
                             IN ULONG HandleAttributes,
                             OUT HANDLE *TokenHandle)
{
    PTHREAD Thread = AsyncState.AsyncContext->Thread;
    assert(Thread != NULL);
    return SepOpenThreadToken(Thread, ThreadHandle, DesiredAccess, OpenAsSelf,
			      HandleAttributes, TokenHandle);
}

static ULONG SepTokenSidArrayLength(IN PSEP_TOKEN_SID Sids,
				    IN ULONG Count)
{
    ULONG Length = 0;
    for (ULONG i = 0; i < Count; i++) {
	Length += Sids[i].Length;
    }
    return Length;
}

static ULONG SepTokenGroupsRequiredLength(IN ULONG Count,
					  IN PSEP_TOKEN_SID Groups)
{
    return FIELD_OFFSET(TOKEN_GROUPS, Groups) + Count * sizeof(SID_AND_ATTRIBUTES) +
	SepTokenSidArrayLength(Groups, Count);
}

/*
 * Write SID pointers as offsets from the start of the output buffer. The
 * NTDLL client stub turns them back into pointers in the caller's buffer.
 */
static PUCHAR SepWriteTokenSidArray(OUT PSID_AND_ATTRIBUTES Dest,
				    IN PSEP_TOKEN_SID Src,
				    IN ULONG Count,
				    IN PUCHAR SidArea,
				    IN PVOID Buffer)
{
    for (ULONG i = 0; i < Count; i++) {
	RtlCopyMemory(SidArea, Src[i].Sid, Src[i].Length);
	Dest[i].Sid = (PSID)(ULONG_PTR)(SidArea - (PUCHAR)Buffer);
	Dest[i].Attributes = Src[i].Attributes;
	SidArea += Src[i].Length;
    }
    return SidArea;
}

static NTSTATUS SepGetTokenQueryAccess(IN TOKEN_INFORMATION_CLASS Class,
				       OUT ACCESS_MASK *DesiredAccess)
{
    switch (Class) {
    case TokenUser:
    case TokenGroups:
    case TokenPrivileges:
    case TokenOwner:
    case TokenPrimaryGroup:
    case TokenDefaultDacl:
    case TokenType:
    case TokenImpersonationLevel:
    case TokenStatistics:
    case TokenRestrictedSids:
    case TokenSessionId:
    case TokenGroupsAndPrivileges:
    case TokenSandBoxInert:
    case TokenOrigin:
	*DesiredAccess = TOKEN_QUERY;
	return STATUS_SUCCESS;

    case TokenSource:
	*DesiredAccess = TOKEN_QUERY_SOURCE;
	return STATUS_SUCCESS;

    default:
	return STATUS_INVALID_INFO_CLASS;
    }
}

NTSTATUS SepQueryTokenInformation(IN PTOKEN Token,
				  IN TOKEN_INFORMATION_CLASS TokenInformationClass,
				  OUT OPTIONAL PVOID TokenInformationBuffer,
				  IN ULONG TokenInformationLength,
				  OUT OPTIONAL ULONG *ReturnLength)
{
    assert(Token != NULL);
    ULONG RequiredLength;

    switch (TokenInformationClass) {
    case TokenUser:
	RequiredLength = FIELD_OFFSET(TOKEN_USER, User) +
	    sizeof(SID_AND_ATTRIBUTES) + Token->User.Length;
	break;

    case TokenGroups:
	RequiredLength = SepTokenGroupsRequiredLength(Token->GroupCount,
						      Token->Groups);
	break;

    case TokenPrivileges:
	RequiredLength = FIELD_OFFSET(TOKEN_PRIVILEGES, Privileges) +
	    Token->PrivilegeCount * sizeof(LUID_AND_ATTRIBUTES);
	break;

    case TokenOwner:
	RequiredLength = sizeof(TOKEN_OWNER) + Token->Owner.Length;
	break;

    case TokenPrimaryGroup:
	RequiredLength = sizeof(TOKEN_PRIMARY_GROUP) +
	    Token->PrimaryGroup.Length;
	break;

    case TokenDefaultDacl:
	RequiredLength = sizeof(TOKEN_DEFAULT_DACL);
	if (Token->DefaultDacl != NULL) {
	    RequiredLength += Token->DefaultDacl->AclSize;
	}
	break;

    case TokenSource:
	RequiredLength = sizeof(TOKEN_SOURCE);
	break;

    case TokenType:
	RequiredLength = sizeof(TOKEN_TYPE);
	break;

    case TokenImpersonationLevel:
	if (Token->Type != TokenImpersonation) {
	    return STATUS_INVALID_INFO_CLASS;
	}
	RequiredLength = sizeof(SECURITY_IMPERSONATION_LEVEL);
	break;

    case TokenStatistics:
	RequiredLength = sizeof(TOKEN_STATISTICS);
	break;

    case TokenRestrictedSids:
	RequiredLength = SepTokenGroupsRequiredLength(Token->RestrictedSidCount,
						      Token->RestrictedSids);
	break;

    case TokenSessionId:
	RequiredLength = sizeof(ULONG);
	break;

    case TokenGroupsAndPrivileges:
	RequiredLength = sizeof(TOKEN_GROUPS_AND_PRIVILEGES) +
	    (Token->GroupCount + 1) * sizeof(SID_AND_ATTRIBUTES) +
	    Token->User.Length +
	    SepTokenSidArrayLength(Token->Groups, Token->GroupCount) +
	    Token->RestrictedSidCount * sizeof(SID_AND_ATTRIBUTES) +
	    SepTokenSidArrayLength(Token->RestrictedSids, Token->RestrictedSidCount) +
	    Token->PrivilegeCount * sizeof(LUID_AND_ATTRIBUTES);
	break;

    case TokenSandBoxInert:
	RequiredLength = sizeof(ULONG);
	break;

    case TokenOrigin:
	RequiredLength = sizeof(TOKEN_ORIGIN);
	break;

    default:
	return STATUS_INVALID_INFO_CLASS;
    }

    if (ReturnLength != NULL) {
	*ReturnLength = RequiredLength;
    }
    if (TokenInformationBuffer == NULL ||
	TokenInformationLength < RequiredLength) {
	return STATUS_BUFFER_TOO_SMALL;
    }

    RtlZeroMemory(TokenInformationBuffer, RequiredLength);
    switch (TokenInformationClass) {
    case TokenUser:
    {
	PTOKEN_USER User = TokenInformationBuffer;
	SepWriteTokenSidArray(&User->User, &Token->User, 1,
			      (PUCHAR)TokenInformationBuffer + sizeof(TOKEN_USER),
			      TokenInformationBuffer);
	break;
    }

    case TokenGroups:
    {
	PTOKEN_GROUPS Groups = TokenInformationBuffer;
	PUCHAR SidArea = (PUCHAR)TokenInformationBuffer +
	    FIELD_OFFSET(TOKEN_GROUPS, Groups) +
	    Token->GroupCount * sizeof(SID_AND_ATTRIBUTES);
	Groups->GroupCount = Token->GroupCount;
	SepWriteTokenSidArray(Groups->Groups, Token->Groups,
			      Token->GroupCount, SidArea,
			      TokenInformationBuffer);
	break;
    }

    case TokenPrivileges:
    {
	PTOKEN_PRIVILEGES Privileges = TokenInformationBuffer;
	Privileges->PrivilegeCount = Token->PrivilegeCount;
	RtlCopyMemory(Privileges->Privileges, Token->Privileges,
		      Token->PrivilegeCount * sizeof(LUID_AND_ATTRIBUTES));
	break;
    }

    case TokenOwner:
    {
	PTOKEN_OWNER Owner = TokenInformationBuffer;
	PUCHAR SidArea = (PUCHAR)TokenInformationBuffer + sizeof(TOKEN_OWNER);
	RtlCopyMemory(SidArea, Token->Owner.Sid, Token->Owner.Length);
	Owner->Owner = (PSID)(ULONG_PTR)
	    (SidArea - (PUCHAR)TokenInformationBuffer);
	break;
    }

    case TokenPrimaryGroup:
    {
	PTOKEN_PRIMARY_GROUP PrimaryGroup = TokenInformationBuffer;
	PUCHAR SidArea = (PUCHAR)TokenInformationBuffer +
	    sizeof(TOKEN_PRIMARY_GROUP);
	RtlCopyMemory(SidArea, Token->PrimaryGroup.Sid,
		      Token->PrimaryGroup.Length);
	PrimaryGroup->PrimaryGroup = (PSID)(ULONG_PTR)
	    (SidArea - (PUCHAR)TokenInformationBuffer);
	break;
    }

    case TokenDefaultDacl:
    {
	PTOKEN_DEFAULT_DACL DefaultDacl = TokenInformationBuffer;
	if (Token->DefaultDacl != NULL) {
	    PUCHAR DaclArea = (PUCHAR)TokenInformationBuffer +
		sizeof(TOKEN_DEFAULT_DACL);
	    RtlCopyMemory(DaclArea, Token->DefaultDacl,
			  Token->DefaultDacl->AclSize);
	    DefaultDacl->DefaultDacl = (PACL)(ULONG_PTR)
		(DaclArea - (PUCHAR)TokenInformationBuffer);
	}
	break;
    }

    case TokenSource:
	RtlCopyMemory(TokenInformationBuffer, &Token->Source,
		      sizeof(TOKEN_SOURCE));
	break;

    case TokenType:
	*(PTOKEN_TYPE)TokenInformationBuffer = Token->Type;
	break;

    case TokenImpersonationLevel:
	*(PSECURITY_IMPERSONATION_LEVEL)TokenInformationBuffer =
	    Token->ImpersonationLevel;
	break;

    case TokenStatistics:
    {
	PTOKEN_STATISTICS Statistics = TokenInformationBuffer;
	Statistics->TokenId = Token->TokenId;
	Statistics->AuthenticationId = Token->AuthenticationId;
	Statistics->ExpirationTime = Token->ExpirationTime;
	Statistics->TokenType = Token->Type;
	Statistics->ImpersonationLevel = Token->ImpersonationLevel;
	Statistics->DynamicCharged = Token->DynamicCharged;
	Statistics->DynamicAvailable = Token->DynamicAvailable;
	Statistics->GroupCount = Token->GroupCount;
	Statistics->PrivilegeCount = Token->PrivilegeCount;
	Statistics->ModifiedId = Token->ModifiedId;
	break;
    }

    case TokenRestrictedSids:
    {
	PTOKEN_GROUPS Groups = TokenInformationBuffer;
	PUCHAR SidArea = (PUCHAR)TokenInformationBuffer +
	    FIELD_OFFSET(TOKEN_GROUPS, Groups) +
	    Token->RestrictedSidCount * sizeof(SID_AND_ATTRIBUTES);
	Groups->GroupCount = Token->RestrictedSidCount;
	SepWriteTokenSidArray(Groups->Groups, Token->RestrictedSids,
			      Token->RestrictedSidCount, SidArea,
			      TokenInformationBuffer);
	break;
    }

    case TokenSessionId:
	*(PULONG)TokenInformationBuffer = Token->SessionId;
	break;

    case TokenGroupsAndPrivileges:
    {
	PTOKEN_GROUPS_AND_PRIVILEGES Info = TokenInformationBuffer;
	ULONG SidCount = Token->GroupCount + 1;
	PSID_AND_ATTRIBUTES Sids = (PSID_AND_ATTRIBUTES)
	    ((PUCHAR)TokenInformationBuffer +
	     sizeof(TOKEN_GROUPS_AND_PRIVILEGES));
	PUCHAR SidArea = (PUCHAR)&Sids[SidCount];

	Info->SidCount = SidCount;
	Info->Sids = (PSID_AND_ATTRIBUTES)(ULONG_PTR)
	    sizeof(TOKEN_GROUPS_AND_PRIVILEGES);
	SepWriteTokenSidArray(&Sids[0], &Token->User, 1, SidArea,
			      TokenInformationBuffer);
	SidArea += Token->User.Length;
	SidArea = SepWriteTokenSidArray(&Sids[1], Token->Groups,
					Token->GroupCount, SidArea,
					TokenInformationBuffer);
	Info->SidLength = (ULONG)(SidArea - (PUCHAR)Sids);

	Info->RestrictedSidCount = Token->RestrictedSidCount;
	if (Token->RestrictedSidCount != 0) {
	    PSID_AND_ATTRIBUTES RestrictedSids = (PSID_AND_ATTRIBUTES)SidArea;
	    PUCHAR RestrictedStart = SidArea;
	    SidArea += Token->RestrictedSidCount *
		sizeof(SID_AND_ATTRIBUTES);
	    Info->RestrictedSids = (PSID_AND_ATTRIBUTES)(ULONG_PTR)
		(RestrictedStart - (PUCHAR)TokenInformationBuffer);
	    SidArea = SepWriteTokenSidArray(RestrictedSids,
					    Token->RestrictedSids,
					    Token->RestrictedSidCount,
					    SidArea,
					    TokenInformationBuffer);
	    Info->RestrictedSidLength =
		(ULONG)(SidArea - RestrictedStart);
	}

	Info->PrivilegeCount = Token->PrivilegeCount;
	if (Token->PrivilegeCount != 0) {
	    Info->Privileges = (PLUID_AND_ATTRIBUTES)(ULONG_PTR)
		(SidArea - (PUCHAR)TokenInformationBuffer);
	    Info->PrivilegeLength = Token->PrivilegeCount *
		sizeof(LUID_AND_ATTRIBUTES);
	    RtlCopyMemory(SidArea, Token->Privileges,
			  Info->PrivilegeLength);
	    SidArea += Info->PrivilegeLength;
	}
	Info->AuthenticationId = Token->AuthenticationId;
	assert(SidArea == (PUCHAR)TokenInformationBuffer + RequiredLength);
	break;
    }

    case TokenSandBoxInert:
	*(PULONG)TokenInformationBuffer =
	    (Token->Flags & SEP_TOKEN_FLAG_SANDBOX_INERT) ? 1 : 0;
	break;

    case TokenOrigin:
	((PTOKEN_ORIGIN)TokenInformationBuffer)->OriginatingLogonSession =
	    Token->OriginatingLogonSession;
	break;

    default:
	assert(FALSE);
	return STATUS_INVALID_INFO_CLASS;
    }

    if (ReturnLength != NULL) {
	*ReturnLength = RequiredLength;
    }
    return STATUS_SUCCESS;
}

NTSTATUS NtQueryInformationToken(IN ASYNC_STATE AsyncState,
                                 IN HANDLE TokenHandle,
                                 IN TOKEN_INFORMATION_CLASS TokenInformationClass,
                                 IN PVOID TokenInformationBuffer,
                                 IN ULONG TokenInformationLength,
                                 OUT OPTIONAL ULONG *ReturnLength)
{
    PTHREAD Thread = AsyncState.AsyncContext->Thread;
    assert(Thread != NULL);
    ACCESS_MASK DesiredAccess;
    RET_ERR(SepGetTokenQueryAccess(TokenInformationClass, &DesiredAccess));

    PTOKEN Token = NULL;
    RET_ERR(ObReferenceObjectByHandle(Thread, TokenHandle, DesiredAccess,
				      OBJECT_TYPE_TOKEN, (POBJECT *)&Token, NULL));
    NTSTATUS Status = SepQueryTokenInformation(Token, TokenInformationClass,
					       TokenInformationBuffer,
					       TokenInformationLength,
					       ReturnLength);
    ObDereferenceObject(Token);
    return Status;
}

static ULONG SepTokenPrivilegesRequiredLength(IN ULONG Count)
{
    return FIELD_OFFSET(TOKEN_PRIVILEGES, Privileges) +
	Count * sizeof(LUID_AND_ATTRIBUTES);
}

static BOOLEAN SepTokenHoldsPrivilege(IN PTOKEN Token,
				      IN PLUID Luid)
{
    for (ULONG i = 0; i < Token->PrivilegeCount; i++) {
	if (RtlEqualLuid(&Token->Privileges[i].Luid, Luid)) {
	    return TRUE;
	}
    }
    return FALSE;
}

static BOOLEAN SepComputePrivilegeChange(IN PTOKEN Token,
					 IN ULONG Index,
					 IN BOOLEAN DisableAllPrivileges,
					 IN OPTIONAL PTOKEN_PRIVILEGES NewState,
					 OUT PULONG NewAttributes,
					 OUT PBOOLEAN Remove)
{
    LUID_AND_ATTRIBUTES Current = Token->Privileges[Index];

    if (DisableAllPrivileges) {
	*NewAttributes = Current.Attributes & ~SE_PRIVILEGE_ENABLED;
	*Remove = FALSE;
	return TRUE;
    }

    for (ULONG i = 0; i < NewState->PrivilegeCount; i++) {
	LUID_AND_ATTRIBUTES Request = NewState->Privileges[i];
	if (!RtlEqualLuid(&Current.Luid, &Request.Luid)) {
	    continue;
	}
	*NewAttributes = Current.Attributes & ~SE_PRIVILEGE_ENABLED;
	if (Request.Attributes & SE_PRIVILEGE_REMOVED) {
	    *Remove = TRUE;
	} else {
	    *Remove = FALSE;
	    if (Request.Attributes & SE_PRIVILEGE_ENABLED) {
		*NewAttributes |= SE_PRIVILEGE_ENABLED;
	    }
	}
	return TRUE;
    }
    return FALSE;
}

NTSTATUS SepAdjustTokenPrivileges(IN OUT PTOKEN Token,
				  IN BOOLEAN DisableAllPrivileges,
				  IN OPTIONAL PTOKEN_PRIVILEGES NewState,
				  IN ULONG BufferLength,
				  OUT OPTIONAL PTOKEN_PRIVILEGES PreviousState,
				  OUT OPTIONAL ULONG *ReturnLength)
{
    assert(Token != NULL);
    if (!DisableAllPrivileges && NewState == NULL) {
	return STATUS_INVALID_PARAMETER;
    }

    BOOLEAN AllAssigned = TRUE;
    if (!DisableAllPrivileges) {
	for (ULONG i = 0; i < NewState->PrivilegeCount; i++) {
	    if (!SepTokenHoldsPrivilege(Token, &NewState->Privileges[i].Luid)) {
		AllAssigned = FALSE;
	    }
	}
    }

    ULONG ChangeCount = 0;
    for (ULONG i = 0; i < Token->PrivilegeCount; i++) {
	ULONG NewAttributes;
	BOOLEAN Remove;
	if (!SepComputePrivilegeChange(Token, i, DisableAllPrivileges,
				       NewState, &NewAttributes, &Remove)) {
	    continue;
	}
	if (Remove ||
	    NewAttributes != Token->Privileges[i].Attributes) {
	    ChangeCount++;
	}
    }

    ULONG RequiredLength = SepTokenPrivilegesRequiredLength(ChangeCount);
    if (ReturnLength != NULL) {
	*ReturnLength = RequiredLength;
    }
    if (PreviousState != NULL) {
	if (BufferLength < RequiredLength) {
	    return STATUS_BUFFER_TOO_SMALL;
	}
    }

    ULONG Destination = 0;
    ULONG PreviousCount = 0;
    for (ULONG i = 0; i < Token->PrivilegeCount; i++) {
	LUID_AND_ATTRIBUTES Current = Token->Privileges[i];
	ULONG NewAttributes;
	BOOLEAN Remove;
	BOOLEAN Matched = SepComputePrivilegeChange(Token, i,
						    DisableAllPrivileges, NewState,
						    &NewAttributes, &Remove);
	BOOLEAN Changed = Matched && (Remove || NewAttributes != Current.Attributes);

	if (Changed) {
	    if (PreviousState != NULL) {
		PreviousState->Privileges[PreviousCount] = Current;
	    }
	    PreviousCount++;
	}
	if (Matched && Remove) {
	    continue;
	}
	if (Destination != i) {
	    Token->Privileges[Destination] = Current;
	}
	if (Changed) {
	    Token->Privileges[Destination].Attributes = NewAttributes;
	}
	Destination++;
    }

    assert(PreviousCount == ChangeCount);
    Token->PrivilegeCount = Destination;
    if (PreviousState != NULL) {
	PreviousState->PrivilegeCount = PreviousCount;
    }
    if (PreviousCount != 0) {
	Token->ModifiedId.LowPart = SepAllocateTokenId();
	Token->ModifiedId.HighPart = 0;
    }
    return AllAssigned ? STATUS_SUCCESS : STATUS_NOT_ALL_ASSIGNED;
}

NTSTATUS NtAdjustPrivilegesToken(IN ASYNC_STATE AsyncState,
                                 IN HANDLE TokenHandle,
                                 IN BOOLEAN DisableAllPrivileges,
                                 IN OPTIONAL PTOKEN_PRIVILEGES NewState,
                                 IN ULONG BufferLength,
                                 OUT OPTIONAL PVOID PreviousState,
                                 OUT OPTIONAL ULONG *ReturnLength)
{
    PTHREAD Thread = AsyncState.AsyncContext->Thread;
    assert(Thread != NULL);
    if (!DisableAllPrivileges && NewState == NULL) {
	return STATUS_INVALID_PARAMETER;
    }

    ACCESS_MASK DesiredAccess = TOKEN_ADJUST_PRIVILEGES;
    if (PreviousState != NULL) {
	DesiredAccess |= TOKEN_QUERY;
    }
    PTOKEN Token = NULL;
    RET_ERR(ObReferenceObjectByHandle(Thread, TokenHandle, DesiredAccess,
				      OBJECT_TYPE_TOKEN, (POBJECT *)&Token, NULL));
    NTSTATUS Status = SepAdjustTokenPrivileges(Token, DisableAllPrivileges,
					       NewState, BufferLength,
					       PreviousState, ReturnLength);
    ObDereferenceObject(Token);
    return Status;
}

NTSTATUS NtDuplicateToken(IN ASYNC_STATE AsyncState,
			  IN HANDLE ExistingTokenHandle,
			  IN ACCESS_MASK DesiredAccess,
			  IN OPTIONAL OB_OBJECT_ATTRIBUTES ObjectAttributes,
			  IN BOOLEAN EffectiveOnly,
			  IN TOKEN_TYPE TokenType,
			  OUT HANDLE *NewTokenHandle)
{
    PTHREAD Thread = AsyncState.AsyncContext->Thread;
    assert(Thread != NULL);
    if (TokenType != TokenPrimary && TokenType != TokenImpersonation) {
	return STATUS_INVALID_PARAMETER;
    }

    SECURITY_IMPERSONATION_LEVEL Level = SecurityAnonymous;
    if (ObjectAttributes.Attributes & OBJ_HAS_SECURITY_QOS) {
	PSECURITY_QUALITY_OF_SERVICE Qos = &ObjectAttributes.SecurityQualityOfService;
	if (Qos->Length != sizeof(*Qos) ||
	    !VALID_IMPERSONATION_LEVEL(Qos->ImpersonationLevel)) {
	    return STATUS_INVALID_PARAMETER;
	}
	Level = Qos->ImpersonationLevel;
    }

    PTOKEN Source = NULL;
    ACCESS_MASK SourceGrantedAccess = 0;
    RET_ERR(ObReferenceObjectByHandle(Thread, ExistingTokenHandle,
				      TOKEN_DUPLICATE, OBJECT_TYPE_TOKEN,
				      (POBJECT *)&Source,
				      &SourceGrantedAccess));

    NTSTATUS Status = STATUS_SUCCESS;
    if (Source->Type == TokenImpersonation &&
	(ObjectAttributes.Attributes & OBJ_HAS_SECURITY_QOS) &&
	Level > Source->ImpersonationLevel) {
	Status = STATUS_BAD_IMPERSONATION_LEVEL;
	goto out;
    }
    if (Source->Type == TokenImpersonation &&
	TokenType == TokenPrimary &&
	Source->ImpersonationLevel < SecurityImpersonation) {
	Status = STATUS_BAD_IMPERSONATION_LEVEL;
	goto out;
    }

    ACCESS_MASK RequestedAccess = DesiredAccess ? DesiredAccess : SourceGrantedAccess;
    ACCESS_MASK GrantedAccess = 0;
    Status = SepCheckTokenAccess(Source,
				 SepSelectSubjectToken(Thread, FALSE),
				 RequestedAccess, &GrantedAccess);
    if (!NT_SUCCESS(Status)) {
	goto out;
    }

    TOKEN_CREATE_CONTEXT Ctx = {
	.Type = TokenType,
	.ImpersonationLevel = Level,
	.SourceToken = Source,
	.EffectiveOnly = EffectiveOnly,
    };
    PTOKEN NewToken = NULL;
    Status = ObCreateObject(OBJECT_TYPE_TOKEN, (POBJECT *)&NewToken, &Ctx);
    ObDereferenceObject(Source);
    Source = NULL;
    if (!NT_SUCCESS(Status)) {
	return Status;
    }

    Status = ObCreateHandle(Thread->Process, NewToken, GrantedAccess,
			    ObjectAttributes.Attributes & SE_VALID_TOKEN_HANDLE_ATTRIBUTES,
			    FALSE, NewTokenHandle, NULL);
    if (!NT_SUCCESS(Status)) {
	ObDereferenceObject(NewToken);
	return Status;
    }
    ObMakeTemporaryObject(NewToken);
    return STATUS_SUCCESS;

out:
    ObDereferenceObject(Source);
    return Status;
}

NTSTATUS NtImpersonateThread(IN ASYNC_STATE AsyncState,
			     IN HANDLE ThreadHandle,
			     IN HANDLE ThreadToImpersonate,
			     IN PSECURITY_QUALITY_OF_SERVICE SecurityQualityOfService)
{
    PTHREAD Caller = AsyncState.AsyncContext->Thread;
    assert(Caller != NULL);
    if (SecurityQualityOfService == NULL ||
	SecurityQualityOfService->Length != sizeof(*SecurityQualityOfService) ||
	!VALID_IMPERSONATION_LEVEL(SecurityQualityOfService->ImpersonationLevel)) {
	return STATUS_INVALID_PARAMETER;
    }

    PTHREAD Thread = NULL;
    PTHREAD ThreadToImpersonateObject = NULL;
    RET_ERR(ObReferenceObjectByHandle(Caller, ThreadHandle,
				      THREAD_DIRECT_IMPERSONATION, OBJECT_TYPE_THREAD,
				      (POBJECT *)&Thread, NULL));
    NTSTATUS Status = ObReferenceObjectByHandle(Caller, ThreadToImpersonate,
						THREAD_IMPERSONATE, OBJECT_TYPE_THREAD,
						(POBJECT *)&ThreadToImpersonateObject, NULL);
    if (!NT_SUCCESS(Status)) {
	ObDereferenceObject(Thread);
	return Status;
    }

    PTOKEN SourceToken = ThreadToImpersonateObject->ImpersonationToken;
    if (SourceToken == NULL) {
	SourceToken = ThreadToImpersonateObject->Process->PrimaryToken;
    }
    if (SourceToken == NULL) {
	Status = STATUS_NO_TOKEN;
	goto out;
    }
    ObReferenceObjectByPointer(SourceToken);

    if (SourceToken->Type == TokenImpersonation &&
	(SourceToken->ImpersonationLevel < SecurityImpersonation ||
	 SecurityQualityOfService->ImpersonationLevel > SourceToken->ImpersonationLevel)) {
	Status = STATUS_BAD_IMPERSONATION_LEVEL;
	goto out_source;
    }
    if (SourceToken->Type != TokenPrimary &&
	SourceToken->Type != TokenImpersonation) {
	Status = STATUS_BAD_TOKEN_TYPE;
	goto out_source;
    }

    /*
     * Our token model stores only the resulting impersonation token, so
     * dynamic and static context tracking both produce a snapshot.
     */
    TOKEN_CREATE_CONTEXT Ctx = {
	.Type = TokenImpersonation,
	.ImpersonationLevel = SecurityQualityOfService->ImpersonationLevel,
	.SourceToken = SourceToken,
	.EffectiveOnly = SecurityQualityOfService->EffectiveOnly,
    };
    PTOKEN NewToken = NULL;
    Status = ObCreateObject(OBJECT_TYPE_TOKEN, (POBJECT *)&NewToken, &Ctx);
    if (!NT_SUCCESS(Status)) {
	goto out_source;
    }
    SepMakeTokenTemporary(NewToken);

    PTOKEN OldToken = Thread->ImpersonationToken;
    Thread->ImpersonationToken = NewToken;
    if (OldToken != NULL) {
	ObDereferenceObject(OldToken);
    }

out_source:
    ObDereferenceObject(SourceToken);
out:
    ObDereferenceObject(ThreadToImpersonateObject);
    ObDereferenceObject(Thread);
    return Status;
}
