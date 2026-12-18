#include "tests.h"

VOID KeRunAllTests()
{
    ExRunTests();
    IoRunTests();
    MmRunTests();
    ObRunTests();
    SeRunTests();
    /* Loop forever */
    DbgTrace("All tests done.\n");
    while (TRUE) ;
}
