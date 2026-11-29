- tools: `fix_has_test.py --prove` bounds each parent-commit pytest run (300 s). A regression test that blocks on the
  old code (a planted FIFO) held the regression-tests job until CI cancelled it at 25 min, a red required check on a
  warning-only gate; a run past the bound is now counted as failing without the fix.
