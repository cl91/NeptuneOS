#include "../tests.h"

VOID TestSeTokenObjectLifecycle(VOID);
VOID TestSeTokenOpenHandle(VOID);

VOID SeRunTests(VOID)
{
    TestSeTokenObjectLifecycle();
    TestSeTokenOpenHandle();
}
