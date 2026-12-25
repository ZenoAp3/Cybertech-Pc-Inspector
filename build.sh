#!/bin/bash
# Builds CybertechInspector.exe on Linux with Mono's C# compiler.
set -e; cd "$(dirname "$0")"; mkdir -p build
(cd res && x86_64-w64-mingw32-windres --preprocessor=cat app.rc -O res -o ../build/app.res)
A=/usr/lib/mono/4.8-api; R=""; for d in mscorlib System System.Core System.Drawing System.Windows.Forms System.Management System.Security System.Web.Extensions; do R="$R -r:$A/$d.dll"; done
I="-resource:res/app.ico,app.ico"; for f in scan net sha; do [ -f res/$f.png ] && I="$I -resource:res/$f.png,$f.png"; done
mcs -nostdlib -noconfig -langversion:5 -optimize+ -platform:anycpu -target:winexe -win32res:build/app.res $R $I -out:build/CybertechInspector.exe src/*.cs
