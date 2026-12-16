#include "../tests.h"

static VOID CheckShareAccess(IN PSHARE_ACCESS ShareAccess, IN ULONG OpenCount,
			     IN ULONG Readers, IN ULONG Writers, IN ULONG Deleters,
			     IN ULONG SharedRead, IN ULONG SharedWrite,
			     IN ULONG SharedDelete)
{
    assert(ShareAccess->OpenCount == OpenCount);
    assert(ShareAccess->Readers == Readers);
    assert(ShareAccess->Writers == Writers);
    assert(ShareAccess->Deleters == Deleters);
    assert(ShareAccess->SharedRead == SharedRead);
    assert(ShareAccess->SharedWrite == SharedWrite);
    assert(ShareAccess->SharedDelete == SharedDelete);
}

VOID TestIoShareAccess(VOID)
{
    SHARE_ACCESS ShareAccess = { 0 };
    IO_FILE_OBJECT File1 = { 0 };
    IO_FILE_OBJECT File2 = { 0 };
    IO_FILE_OBJECT File3 = { 0 };
    IO_FILE_OBJECT File4 = { 0 };

    /* The first open allows both readers and writers. */
    IoSetShareAccess(FILE_READ_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, &File1,
		     &ShareAccess);
    CheckShareAccess(&ShareAccess, 1, 1, 0, 0, 1, 1, 0);

    /* The second open only reads, and does not share write access. */
    assert(IoCheckShareAccess(FILE_READ_DATA, FILE_SHARE_READ, &File2, &ShareAccess,
			      TRUE) == STATUS_SUCCESS);
    CheckShareAccess(&ShareAccess, 2, 2, 0, 0, 2, 1, 0);

    /* A later writer conflicts with the second open, even though it is
     * compatible with the first (master) open. */
    assert(IoCheckShareAccess(FILE_WRITE_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, &File3,
			      &ShareAccess, FALSE) == STATUS_SHARING_VIOLATION);

    /* Closing the first open leaves the second open's sharing restriction. */
    IoRemoveShareAccess(&File1, &ShareAccess);
    CheckShareAccess(&ShareAccess, 1, 1, 0, 0, 1, 0, 0);
    assert(IoCheckShareAccess(FILE_WRITE_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, &File3,
			      &ShareAccess, FALSE) == STATUS_SHARING_VIOLATION);

    /* Once the second open is closed, the writer can be opened. */
    IoRemoveShareAccess(&File2, &ShareAccess);
    CheckShareAccess(&ShareAccess, 0, 0, 0, 0, 0, 0, 0);
    assert(IoCheckShareAccess(FILE_WRITE_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, &File3,
			      &ShareAccess, TRUE) == STATUS_SUCCESS);
    CheckShareAccess(&ShareAccess, 1, 0, 1, 0, 1, 1, 0);
    IoRemoveShareAccess(&File3, &ShareAccess);

    /* An open with no access does not contribute to the share counts. */
    IoSetShareAccess(0, FILE_SHARE_READ, &File4, &ShareAccess);
    CheckShareAccess(&ShareAccess, 0, 0, 0, 0, 0, 0, 0);
}
