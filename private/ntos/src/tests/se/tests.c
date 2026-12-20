#include "../tests.h"

VOID TestSeTokenObjectLifecycle(VOID);
VOID TestSeTokenOpenHandle(VOID);
VOID TestSeTokenQueryInfo(VOID);
VOID TestSeTokenAdjustPrivileges(VOID);
VOID TestSeTokenDuplicate(VOID);

VOID SeRunTests(VOID)
{
    TestSeTokenObjectLifecycle();
    TestSeTokenOpenHandle();
    TestSeTokenQueryInfo();
    TestSeTokenAdjustPrivileges();
    TestSeTokenDuplicate();
}
