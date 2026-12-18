#include "sepriv.h"

typedef struct _TOKEN_CREATE_CONTEXT {
    TOKEN_TYPE Type;
    SECURITY_IMPERSONATION_LEVEL ImpersonationLevel;
    PTOKEN SourceToken;
} TOKEN_CREATE_CONTEXT, *PTOKEN_CREATE_CONTEXT;

static PTOKEN SepSystemToken;

static NTSTATUS SepTokenObjectCreateProc(IN POBJECT Object,
					 IN PVOID CreaCtx)
{
    PTOKEN Token = (PTOKEN)Object;
    PTOKEN_CREATE_CONTEXT Ctx = (PTOKEN_CREATE_CONTEXT)CreaCtx;
    if (Ctx == NULL) {
	return STATUS_INVALID_PARAMETER;
    }
    if (Ctx->Type == TokenPrimary && Ctx->SourceToken != NULL &&
	Ctx->SourceToken->Type != TokenPrimary) {
	return STATUS_BAD_TOKEN_TYPE;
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
    return STATUS_SUCCESS;
}

static VOID SepTokenObjectDeleteProc(IN POBJECT Object)
{
    assert(ObObjectIsType(Object, OBJECT_TYPE_TOKEN));
    UNREFERENCED_PARAMETER(Object);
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
    RET_ERR(ObCreateObject(OBJECT_TYPE_TOKEN,
			   (POBJECT *)&SepSystemToken, &Ctx));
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
    return ObCreateObject(OBJECT_TYPE_TOKEN, (POBJECT *)Token, &Ctx);
}

NTSTATUS SeCreateImpersonationToken(IN SECURITY_IMPERSONATION_LEVEL Level,
				    OUT PTOKEN *Token)
{
    assert(Token != NULL);
    *Token = NULL;
    TOKEN_CREATE_CONTEXT Ctx = {
	.Type = TokenImpersonation,
	.ImpersonationLevel = Level,
    };
    return ObCreateObject(OBJECT_TYPE_TOKEN, (POBJECT *)Token, &Ctx);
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
    RET_ERR(ObReferenceObjectByHandle(Caller, ProcessHandle,
				      PROCESS_QUERY_INFORMATION,
				      OBJECT_TYPE_PROCESS, (POBJECT *)&Process));
    NTSTATUS Status = STATUS_NO_TOKEN;
    PTOKEN Token = Process->PrimaryToken;
    if (Token != NULL) {
	Status = Token->Type == TokenPrimary ?
	    SepOpenToken(Caller, Token, DesiredAccess, FALSE,
			 HandleAttributes, TokenHandle) :
	    STATUS_BAD_TOKEN_TYPE;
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
    RET_ERR(ObReferenceObjectByHandle(Caller, ThreadHandle,
				      THREAD_QUERY_INFORMATION,
				      OBJECT_TYPE_THREAD, (POBJECT *)&TargetThread));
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

NTSTATUS NtQueryInformationToken(IN ASYNC_STATE AsyncState,
                                 IN HANDLE TokenHandle,
                                 IN TOKEN_INFORMATION_CLASS TokenInformationClass,
                                 IN PVOID TokenInformationBuffer,
                                 IN ULONG TokenInformationLength,
                                 OUT OPTIONAL ULONG *ReturnLength)
{
    UNIMPLEMENTED;
}

NTSTATUS NtAdjustPrivilegesToken(IN ASYNC_STATE AsyncState,
                                 IN HANDLE TokenHandle,
                                 IN BOOLEAN DisableAllPrivileges,
                                 IN PVOID NewState,
                                 IN ULONG BufferLength,
                                 OUT OPTIONAL PVOID PreviousState,
                                 OUT OPTIONAL ULONG *ReturnLength)
{
    UNIMPLEMENTED;
}

NTSTATUS NtDuplicateToken(IN ASYNC_STATE AsyncState,
			  IN HANDLE ExistingTokenHandle,
			  IN ACCESS_MASK DesiredAccess,
			  IN OPTIONAL OB_OBJECT_ATTRIBUTES ObjectAttributes,
			  IN BOOLEAN EffectiveOnly,
			  IN TOKEN_TYPE TokenType,
			  OUT HANDLE *NewTokenHandle)
{
    UNIMPLEMENTED;
}

NTSTATUS NtImpersonateThread(IN ASYNC_STATE AsyncState,
			     IN HANDLE ThreadHandle,
			     IN HANDLE ThreadToImpersonate,
			     IN PSECURITY_QUALITY_OF_SERVICE SecurityQualityOfService)
{
    UNIMPLEMENTED;
}
