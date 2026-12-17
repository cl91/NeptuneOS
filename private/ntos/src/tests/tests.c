#include "tests.h"

VOID KeRunAllTests()
{
    ExRunTests();
    IoRunTests();
    MmRunTests();
    ObRunTests();
    /* Loop forever */
    DbgTrace("All tests done.\n");
    while (TRUE) ;
}
