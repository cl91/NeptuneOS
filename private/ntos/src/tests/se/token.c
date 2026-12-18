#include "../tests.h"
#include "../../se/sepriv.h"

static PHANDLE_TABLE_ENTRY SepTestFindHandle(IN PPROCESS Process, IN HANDLE Handle)
{
    PAVL_NODE Node = AvlTreeFindNode(&Process->HandleTable.Tree, (MWORD)Handle);
    assert(Node != NULL);
    return CONTAINING_RECORD(Node, HANDLE_TABLE_ENTRY, AvlNode);
}

VOID TestSeTokenObjectLifecycle()
{
    PTOKEN Parent = NULL;
    PTOKEN Child = NULL;

    assert(NT_SUCCESS(SeCreatePrimaryToken(NULL, &Parent)));
    assert(Parent->Type == TokenPrimary);
    assert(NT_SUCCESS(SeCreatePrimaryToken(Parent, &Child)));
    assert(Child->Type == TokenPrimary);
    assert(Child != Parent);

    ObDereferenceObject(Child);
    ObDereferenceObject(Parent);
}

VOID TestSeTokenOpenHandle()
{
    PTOKEN Token = NULL;
    assert(NT_SUCCESS(SeCreateImpersonationToken(SecurityImpersonation, &Token)));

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
