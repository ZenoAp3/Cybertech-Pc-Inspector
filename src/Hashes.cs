using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace Cybertech
{
    class FileHash
    {
        public string Path, Sha256, Sha1, Md5, Error; public long Size; public SigInfo Sig; public Counts Vt; public string VtNote;
        public string Name { get { return System.IO.Path.GetFileName(Path); } }
        public int Level { get { return Vt != null && Vt.Found ? (Vt.Bad >= 3 ? 3 : Vt.Bad + Vt.Suspicious > 0 ? 2 : 0) : 1; } }
        public string Result { get { return Error != null ? "Couldn't read" : Sha256 == null ? "Reading" : Vt == null ? "Not looked up" : !Vt.Found ? "Never seen" : Vt.Bad + " of " + Vt.Total + " flag it"; } }
    }

    static class Hashes
    {
        public const int MaxFiles = 2000;
        static string Hex(byte[] b) { var s = new StringBuilder(); foreach (var x in b) s.Append(x.ToString("x2")); return s.ToString(); }

        public static string TrySha256(string path)
        {
            try { using (var s = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) using (var h = SHA256.Create()) return Hex(h.ComputeHash(s)); }
            catch (IOException) { return null; } catch (UnauthorizedAccessException) { return null; } catch (ArgumentException) { return null; } catch (NotSupportedException) { return null; }
        }

        // Reads the file once and feeds all three hashes, so large files aren't read three times.
        public static void Fill(FileHash f, CancellationToken stop)
        {
            try
            {
                using (var s = new FileStream(f.Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 20, FileOptions.SequentialScan))
                using (var a = SHA256.Create()) using (var b = SHA1.Create()) using (var c = MD5.Create())
                {
                    f.Size = s.Length; var buf = new byte[1 << 20]; int n;
                    while ((n = s.Read(buf, 0, buf.Length)) > 0) { stop.ThrowIfCancellationRequested(); a.TransformBlock(buf, 0, n, null, 0); b.TransformBlock(buf, 0, n, null, 0); c.TransformBlock(buf, 0, n, null, 0); }
                    a.TransformFinalBlock(buf, 0, 0); b.TransformFinalBlock(buf, 0, 0); c.TransformFinalBlock(buf, 0, 0);
                    f.Sha1 = Hex(b.Hash); f.Md5 = Hex(c.Hash); f.Sha256 = Hex(a.Hash);
                }
                f.Sig = Signature.Check(f.Path);
            }
            catch (UnauthorizedAccessException) { f.Error = "Windows didn't allow this file to be read. Restart as administrator to try again."; }
            catch (IOException e) { f.Error = e.Message; }
        }

        public static List<string> Expand(IEnumerable<string> paths, out bool capped)
        {
            var res = new List<string>(); capped = false; var todo = new Stack<string>(paths);
            while (todo.Count > 0)
            {
                var p = todo.Pop();
                if (File.Exists(p)) { if (res.Count >= MaxFiles) { capped = true; break; } res.Add(p); continue; }
                try
                {
                    if (!Directory.Exists(p) || (new DirectoryInfo(p).Attributes & FileAttributes.ReparsePoint) != 0) continue;
                    foreach (var d in Directory.GetFileSystemEntries(p)) todo.Push(d);
                }
                catch (UnauthorizedAccessException) { } catch (IOException) { }
            }
            res.Sort(StringComparer.OrdinalIgnoreCase); return res;
        }

        public static string Describe(FileHash f)
        {
            var b = new StringBuilder();
            b.AppendLine("# " + f.Name);
            if (f.Error != null) { b.AppendLine("!1 Couldn't read"); b.AppendLine(f.Error); return b.ToString(); }
            if (f.Vt == null) { b.AppendLine("!1 Not looked up yet"); b.AppendLine(f.VtNote ?? "Choose Look up on VirusTotal to see if security vendors know this file. Only the SHA-256 is sent, never the file."); }
            else if (!f.Vt.Found) { b.AppendLine("!1 VirusTotal has never seen this file"); b.AppendLine("That's common for files you made or new releases. For a program you downloaded, be careful. You can upload it for a scan."); }
            else if (f.Vt.Bad >= 3) { b.AppendLine("!3 " + f.Vt.Bad + " of " + f.Vt.Total + " vendors flag it"); b.AppendLine("Don't open it." + (string.IsNullOrEmpty(f.Vt.Name) ? "" : " Vendors call it: " + f.Vt.Name + ".")); }
            else if (f.Vt.Bad + f.Vt.Suspicious > 0) { b.AppendLine("!2 " + (f.Vt.Bad + f.Vt.Suspicious) + " of " + f.Vt.Total + " vendors flag it"); b.AppendLine("One or two flags are often false alarms. Read the full VirusTotal page before you decide."); }
            else { b.AppendLine("!0 No vendor flags it"); b.AppendLine(f.Vt.Total + " vendors checked it and none reported a problem."); }
            b.AppendLine(); b.AppendLine("## Fingerprints"); b.AppendLine("SHA-256: " + f.Sha256); b.AppendLine("SHA-1: " + f.Sha1); b.AppendLine("MD5: " + f.Md5);
            b.AppendLine(); b.AppendLine("## About the file"); b.AppendLine("Path: " + f.Path); b.AppendLine("Size: " + f.Size.ToString("N0") + " bytes"); if (f.Sig != null) b.AppendLine(f.Sig.Describe() + ".");
            return b.ToString();
        }
    }
}
