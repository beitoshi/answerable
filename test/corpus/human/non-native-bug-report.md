# Upload timeout when file name has spaces

When I upload `quarterly report.pdf` from Linux Chrome, server wait 30 seconds and return 504. Small file without space works fine in less than 1 second.

## Steps to reproduce

1. Open `/files/upload` on staging build `41c92be`.
2. Select PDF file named `quarterly report.pdf` (size 2.1 MB).
3. Click Save and check browser network tab.

## Expected vs actual

Expected: file saves and shows link on dashboard. Actual: nginx logs `upstream timed out` while the worker keeps waiting for `mv` to finish with unquoted path.

## Notes

I tested on two different laptops with same result. Quoting the path in `scripts/move_upload.sh` stopped the hang on local copy.
