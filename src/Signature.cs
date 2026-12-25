using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Cybertech
{
    enum SigStatus { Valid, Unsigned, Tampered, Distrusted, Unproven, Missing, Unreadable }

    class SigInfo
    {
        public SigStatus Status;
        public string Signer;     // organisation or common name from the certificate
        public string Issuer;
        public bool Catalog;      // signature is in a Windows catalog, not the file itself
        public uint Code;
        public string Describe()
        {
            switch (Status)
            {
                case SigStatus.Valid: return "Valid signature from " + Signer;
                case SigStatus.Unsigned: return "No digital signature, so the publisher can't be proven";
                case SigStatus.Tampered: return "The signature doesn't match: the file was changed after " + (Signer ?? "its publisher") + " signed it";
                case SigStatus.Distrusted: return "The signing certificate (" + (Signer ?? "unknown") + ") was revoked or is blocked on this PC";
                case SigStatus.Unproven: return "Signed as \"" + (Signer ?? "unknown") + "\", but Windows can't confirm that name is genuine";
                case SigStatus.Missing: return "The file no longer exists";
                default: return "Windows didn't allow this file to be read";
            }
        }
    }

    /// <summary>Asks Windows itself (WinVerifyTrust) whether a file's signature is genuine.</summary>
    static class Signature
    {
        static readonly ConcurrentDictionary<string, SigInfo> Cache = new ConcurrentDictionary<string, SigInfo>(StringComparer.OrdinalIgnoreCase);
        public static void ClearCache() { Cache.Clear(); }
        public static SigInfo Check(string path) { return Cache.GetOrAdd(path, CheckCore); }

        /// <summary>True when a file that ships with Windows verifies. If not, no result can be relied on.</summary>
        public static bool Works()
        {
            var s = Check(Path.Combine(Environment.SystemDirectory, "svchost.exe"));
            return s.Status == SigStatus.Valid && Knowledge.IsMicrosoft(s.Signer);
        }

        static SigInfo CheckCore(string path)
        {
            if (!File.Exists(path)) return new SigInfo { Status = SigStatus.Missing };
            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    var r = Embedded(path);
                    if (r.Status == SigStatus.Unsigned)
                    {
                        IntPtr h = fs.SafeFileHandle.DangerousGetHandle();
                        r = Catalog(path, h, "SHA256") ?? Catalog(path, h, null) ?? r;
                    }
                    return r;
                }
            }
            catch (UnauthorizedAccessException) { return new SigInfo { Status = SigStatus.Unreadable }; }
            catch (IOException) { return new SigInfo { Status = SigStatus.Unreadable }; }
            catch (Exception ex) { Debug.WriteLine(ex); return new SigInfo { Status = SigStatus.Unreadable }; }
        }

        static SigInfo Embedded(string path)
        {
            var fi = new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)), pcwszFilePath = path };
            IntPtr p = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
            Marshal.StructureToPtr(fi, p, false);
            try { return Verify(p, 1, false); }
            finally { Marshal.DestroyStructure(p, typeof(WINTRUST_FILE_INFO)); Marshal.FreeHGlobal(p); }
        }

        static SigInfo Catalog(string path, IntPtr hFile, string alg)
        {
            IntPtr admin = IntPtr.Zero, cat = IntPtr.Zero;
            try
            {
                bool ok = alg != null ? CryptCATAdminAcquireContext2(out admin, IntPtr.Zero, alg, IntPtr.Zero, 0)
                                      : CryptCATAdminAcquireContext(out admin, IntPtr.Zero, 0);
                if (!ok) return null;
                uint len = 0;
                if (alg != null) CryptCATAdminCalcHashFromFileHandle2(admin, hFile, ref len, null, 0);
                else CryptCATAdminCalcHashFromFileHandle(hFile, ref len, null, 0);
                if (len == 0) return null;
                var hash = new byte[len];
                ok = alg != null ? CryptCATAdminCalcHashFromFileHandle2(admin, hFile, ref len, hash, 0)
                                 : CryptCATAdminCalcHashFromFileHandle(hFile, ref len, hash, 0);
                if (!ok) return null;
                IntPtr prev = IntPtr.Zero;
                cat = CryptCATAdminEnumCatalogFromHash(admin, hash, len, 0, ref prev);
                if (cat == IntPtr.Zero) return null;
                var ci = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf(typeof(CATALOG_INFO)) };
                if (!CryptCATCatalogInfoFromContext(cat, ref ci, 0)) return null;

                var tag = new StringBuilder();
                foreach (var b in hash) tag.Append(b.ToString("X2"));
                var gc = GCHandle.Alloc(hash, GCHandleType.Pinned);
                IntPtr p = IntPtr.Zero;
                try
                {
                    var wc = new WINTRUST_CATALOG_INFO {
                        cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_CATALOG_INFO)),
                        pcwszCatalogFilePath = ci.wszCatalogFile, pcwszMemberTag = tag.ToString(), pcwszMemberFilePath = path,
                        hMemberFile = hFile, pbCalculatedFileHash = gc.AddrOfPinnedObject(), cbCalculatedFileHash = len, hCatAdmin = admin };
                    p = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_CATALOG_INFO)));
                    Marshal.StructureToPtr(wc, p, false);
                    return Verify(p, 2, true);
                }
                finally
                {
                    if (p != IntPtr.Zero) { Marshal.DestroyStructure(p, typeof(WINTRUST_CATALOG_INFO)); Marshal.FreeHGlobal(p); }
                    gc.Free();
                }
            }
            catch (EntryPointNotFoundException) { return null; }
            finally
            {
                if (cat != IntPtr.Zero) CryptCATAdminReleaseCatalogContext(admin, cat, 0);
                if (admin != IntPtr.Zero) CryptCATAdminReleaseContext(admin, 0);
            }
        }

        static SigInfo Verify(IntPtr subject, uint choice, bool catalog)
        {
            var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
            var d = new WINTRUST_DATA {
                cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA)), dwUIChoice = 2, fdwRevocationChecks = 0,
                dwUnionChoice = choice, pUnion = subject, dwStateAction = 1,
                dwProvFlags = 0x1000 | 0x10 }; // cached data only, so a scan never waits on the network
            uint rc = unchecked((uint)WinVerifyTrust(new IntPtr(-1), ref action, ref d));
            var r = new SigInfo { Code = rc, Catalog = catalog };
            try
            {
                IntPtr prov = d.hWVTStateData == IntPtr.Zero ? IntPtr.Zero : WTHelperProvDataFromStateData(d.hWVTStateData);
                IntPtr sgnr = prov == IntPtr.Zero ? IntPtr.Zero : WTHelperGetProvSignerFromChain(prov, 0, false, 0);
                IntPtr cert = sgnr == IntPtr.Zero ? IntPtr.Zero : WTHelperGetProvCertFromChain(sgnr, 0);
                if (cert != IntPtr.Zero)
                {
                    IntPtr ctx = Marshal.ReadIntPtr(cert, IntPtr.Size); // CRYPT_PROVIDER_CERT.pCert
                    if (ctx != IntPtr.Zero)
                    {
                        // CERT_CONTEXT: encoding type, pointer to the certificate, its length
                        var raw = new byte[Marshal.ReadInt32(ctx, IntPtr.Size * 2)];
                        Marshal.Copy(Marshal.ReadIntPtr(ctx, IntPtr.Size), raw, 0, raw.Length);
                        var x = new X509Certificate2(raw);
                        r.Signer = Part(x.SubjectName, "O") ?? Part(x.SubjectName, "CN") ?? x.GetNameInfo(X509NameType.SimpleName, false);
                        r.Issuer = x.GetNameInfo(X509NameType.SimpleName, true);
                    }
                }
            }
            catch (Exception ex) { Debug.WriteLine(ex); }
            finally { d.dwStateAction = 2; WinVerifyTrust(new IntPtr(-1), ref action, ref d); }
            r.Status = FromCode(rc);
            if (r.Status == SigStatus.Valid && string.IsNullOrEmpty(r.Signer)) r.Signer = "an unnamed publisher";
            return r;
        }

        public static SigStatus FromCode(uint rc)
        {
            switch (rc)
            {
                case 0: return SigStatus.Valid;
                case 0x800B0100: case 0x800B0003: case 0x800B0001: case 0x800B0002: return SigStatus.Unsigned;
                case 0x80096010: return SigStatus.Tampered;
                case 0x800B010C: case 0x800B0111: return SigStatus.Distrusted;
                case 0x80070005: case 0x80070020: return SigStatus.Unreadable;
                default: return SigStatus.Unproven;
            }
        }

        public static string Unquote(string s)
        {
            s = s.Trim(); if (s.Length >= 2 && s[0] == '"' && s[s.Length - 1] == '"') s = s.Substring(1, s.Length - 2);
            return s.Replace("\"\"", "\"").Trim();
        }

        static string Part(X500DistinguishedName n, string key)
        {
            foreach (var line in n.Decode(X500DistinguishedNameFlags.UseNewLines).Split('\n'))
            {
                var t = line.Trim();
                if (t.StartsWith(key + "=", StringComparison.OrdinalIgnoreCase)) return Unquote(t.Substring(key.Length + 1));
            }
            return null;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct WINTRUST_FILE_INFO { public uint cbStruct; [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath; public IntPtr hFile; public IntPtr pgKnownSubject; }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct WINTRUST_CATALOG_INFO
        {
            public uint cbStruct; public uint dwCatalogVersion;
            [MarshalAs(UnmanagedType.LPWStr)] public string pcwszCatalogFilePath;
            [MarshalAs(UnmanagedType.LPWStr)] public string pcwszMemberTag;
            [MarshalAs(UnmanagedType.LPWStr)] public string pcwszMemberFilePath;
            public IntPtr hMemberFile; public IntPtr pbCalculatedFileHash; public uint cbCalculatedFileHash; public IntPtr pcCatalogContext; public IntPtr hCatAdmin;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct WINTRUST_DATA
        {
            public uint cbStruct; public IntPtr pPolicyCallbackData; public IntPtr pSIPClientData; public uint dwUIChoice; public uint fdwRevocationChecks;
            public uint dwUnionChoice; public IntPtr pUnion; public uint dwStateAction; public IntPtr hWVTStateData; public IntPtr pwszURLReference; public uint dwProvFlags; public uint dwUIContext;
        }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct CATALOG_INFO { public uint cbStruct; [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string wszCatalogFile; }

        [DllImport("wintrust.dll")] static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WINTRUST_DATA data);
        [DllImport("wintrust.dll")] static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);
        [DllImport("wintrust.dll")] static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr prov, uint idx, [MarshalAs(UnmanagedType.Bool)] bool counter, uint cidx);
        [DllImport("wintrust.dll")] static extern IntPtr WTHelperGetProvCertFromChain(IntPtr sgnr, uint idx);
        [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] static extern bool CryptCATAdminAcquireContext2(out IntPtr h, IntPtr sub, string alg, IntPtr policy, uint flags);
        [DllImport("wintrust.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] static extern bool CryptCATAdminAcquireContext(out IntPtr h, IntPtr sub, uint flags);
        [DllImport("wintrust.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr admin, IntPtr file, ref uint cb, byte[] hash, uint flags);
        [DllImport("wintrust.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] static extern bool CryptCATAdminCalcHashFromFileHandle(IntPtr file, ref uint cb, byte[] hash, uint flags);
        [DllImport("wintrust.dll", SetLastError = true)] static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr admin, byte[] hash, uint cb, uint flags, ref IntPtr prev);
        [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] static extern bool CryptCATCatalogInfoFromContext(IntPtr cat, ref CATALOG_INFO info, uint flags);
        [DllImport("wintrust.dll")] static extern bool CryptCATAdminReleaseCatalogContext(IntPtr admin, IntPtr cat, uint flags);
        [DllImport("wintrust.dll")] static extern bool CryptCATAdminReleaseContext(IntPtr admin, uint flags);
    }
}
