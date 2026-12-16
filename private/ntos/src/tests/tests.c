#include "tests.h"

VOID KeRunAllTests()
{
    ExRunTests();
    IoRunTests();
    MmRunTests();
    /* Loop forever */
    DbgTrace("All tests done.\n");
    while (TRUE) ;
}
