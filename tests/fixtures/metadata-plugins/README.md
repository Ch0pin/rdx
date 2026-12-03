# Synthetic metadata plugin fixture

`classes.dex` contains only the synthetic sources embedded in `build_fixture.py`:
11 Retrofit-style GET declarations (including one dynamic URL with an Authorization
header parameter), and four `demo.Tag` usages covering class, field, method and
parameter targets. It contains no networking implementation or private app data.

Regenerate with `python3 build_fixture.py --d8 /absolute/path/to/Android/build-tools/d8`.
The checked-in fixture was generated using Android build-tools 35.0.0 and Java
release-8 class files. Java and d8 are needed only to regenerate this 2.6 KiB test
input, not to run the plugins or tests.
