@echo off
rem Rebuilds the app on Windows with the C# compiler that is part of .NET Framework 4.8.
cd /d "%~dp0"
if not exist build mkdir build
"%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /optimize+ /target:winexe /win32icon:res\app.ico /win32manifest:res\app.manifest ^
 /r:System.dll,System.Core.dll,System.Drawing.dll,System.Windows.Forms.dll,System.Management.dll,System.Security.dll,System.Web.Extensions.dll ^
 /resource:res\app.ico,app.ico /resource:res\scan.png,scan.png /resource:res\net.png,net.png /resource:res\sha.png,sha.png ^
 /out:build\CybertechInspector.exe src\*.cs
pause
