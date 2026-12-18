#include "../tests.h"

VOID TestSeTokenObjectLifecycle(VOID);
VOID TestSeTokenOpenHandle(VOID);
VOID TestSeTokenQueryInfo(VOID);

VOID SeRunTests(VOID)
{
    TestSeTokenObjectLifecycle();
    TestSeTokenOpenHandle();
    TestSeTokenQueryInfo();
}
