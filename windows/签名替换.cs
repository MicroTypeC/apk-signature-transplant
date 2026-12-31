// SPDX-License-Identifier: MIT
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;

namespace SigReplace
{
    internal static class Program
    {
        private const string Magic = "APK Sig Block 42";
        private const string OutSuffix = "_已替换签名.apk";

        private static readonly Dictionary<uint, string> PairNames = new Dictionary<uint, string>
        {
            {0x7109871A, "v2"}, {0xF05368C0, "v3"}, {0x1B93AD61, "v3.1"},
            {0x6DFF800D, "source-stamp"}, {0x42726577, "verity-padding"}, {0x504B4453, "dependency-info"}
        };

        private static string BaseDir
        {
            get { return AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\'); }
        }

        // ------------------------------------------------------------
        // ZIP / signing block primitives
        // ------------------------------------------------------------

        private static bool IsSigMeta(string name)
        {
            if (!name.StartsWith("META-INF/", StringComparison.Ordinal)) return false;
            if (name.EndsWith("/")) return false;
            string b = name.Substring(9);
            if (b.Contains("/")) return false;
            string u = b.ToUpperInvariant();
            return u == "MANIFEST.MF" || u.EndsWith(".SF") || u.EndsWith(".RSA") || u.EndsWith(".DSA") || u.EndsWith(".EC");
        }

        private static int FindEocd(byte[] d)
        {
            int start = Math.Max(0, d.Length - 65557);
            for (int i = d.Length - 22; i >= start; i--)
            {
                if (d[i] == 0x50 && d[i + 1] == 0x4B && d[i + 2] == 0x05 && d[i + 3] == 0x06) return i;
            }
            return -1;
        }

        private static byte[] GetBlock(byte[] d)
        {
            int e = FindEocd(d);
            if (e < 0) return null;
            long cd = BitConverter.ToUInt32(d, e + 16);
            if (cd < 24 || cd > d.Length) return null;
            int c = (int)cd;
            for (int i = 0; i < 16; i++)
                if (d[c - 16 + i] != (byte)Magic[i]) return null;
            ulong size2 = BitConverter.ToUInt64(d, c - 24);
            if (size2 == 0 || (long)size2 + 8 > c) return null;
            int start = c - (int)size2 - 8;
            if (start < 0) return null;
            if (BitConverter.ToUInt64(d, start) != size2) return null;
            byte[] block = new byte[c - start];
            Buffer.BlockCopy(d, start, block, 0, block.Length);
            return block;
        }

        private static List<string> BlockPairs(byte[] blk)
        {
            var list = new List<string>();
            if (blk == null) return list;
            int pos = 8, end = blk.Length - 24;
            while (pos + 12 <= end)
            {
                ulong plen = BitConverter.ToUInt64(blk, pos);
                if (plen < 4 || (long)pos + 8 + (long)plen > end) break;
                uint pid = BitConverter.ToUInt32(blk, pos + 8);
                string nm;
                list.Add(PairNames.TryGetValue(pid, out nm) ? nm : ("0x" + pid.ToString("x8")));
                pos += 8 + (int)plen;
            }
            return list;
        }

        private sealed class Info
        {
            public string Path;
            public long Size;
            public List<string> V1 = new List<string>();
            public List<string> Pairs = new List<string>();
            public byte[] Block;
            public bool SourceLike
            {
                get { return Pairs.Contains("v2") || Pairs.Contains("v3") || Pairs.Contains("v3.1"); }
            }
        }

        private static Info GetInfo(string path)
        {
            var info = new Info();
            info.Path = path;
            info.Size = new FileInfo(path).Length;
            byte[] d = File.ReadAllBytes(path);
            using (var z = ZipFile.OpenRead(path))
            {
                foreach (var e in z.Entries)
                    if (IsSigMeta(e.FullName)) info.V1.Add(e.FullName);
            }
            info.V1.Sort(StringComparer.Ordinal);
            info.Block = GetBlock(d);
            info.Pairs = BlockPairs(info.Block);
            return info;
        }

        private sealed class MetaEntry
        {
            public string Name;
            public byte[] Data;
            public DateTimeOffset Mtime;
        }

        private static List<MetaEntry> ReadMeta(string path)
        {
            var list = new List<MetaEntry>();
            using (var z = ZipFile.OpenRead(path))
            {
                foreach (var e in z.Entries)
                {
                    if (!IsSigMeta(e.FullName)) continue;
                    var me = new MetaEntry();
                    me.Name = e.FullName;
                    me.Mtime = e.LastWriteTime;
                    using (var ms = new MemoryStream())
                    {
                        using (var s = e.Open()) s.CopyTo(ms);
                        me.Data = ms.ToArray();
                    }
                    list.Add(me);
                }
            }
            return list;
        }

        // ------------------------------------------------------------
        // transplant steps
        // ------------------------------------------------------------

        private static string FindZipalign()
        {
            string[] cands = new string[]
            {
                Path.Combine(BaseDir, "zipalign.exe"),
                @"D:\Android\build-tools-34\zipalign.exe",
                @"D:\Android\build-tools-35\zipalign.exe",
                @"D:\Android\build-tools-36\zipalign.exe"
            };
            foreach (var c in cands) if (File.Exists(c)) return c;
            try
            {
                var p = new ProcessStartInfo("where", "zipalign");
                p.RedirectStandardOutput = true; p.UseShellExecute = false; p.CreateNoWindow = true;
                using (var pr = Process.Start(p))
                {
                    string outp = pr.StandardOutput.ReadToEnd(); pr.WaitForExit();
                    var first = outp.Split(new[] {'\r', '\n'}, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
                    if (first != null && File.Exists(first.Trim())) return first.Trim();
                }
            }
            catch { }
            return null;
        }

        private static bool ZipalignFile(string path)
        {
            string za = FindZipalign();
            if (za == null) { Console.WriteLine("  [WARN] 找不到 zipalign，跳过对齐"); return false; }
            string outp = path + ".aligned";
            foreach (var fl in new[] {"-p -f 4", "-f 4"})
            {
                try
                {
                    if (File.Exists(outp)) File.Delete(outp);
                    var psi = new ProcessStartInfo(za, fl + " \"" + path + "\" \"" + outp + "\"");
                    psi.UseShellExecute = false; psi.CreateNoWindow = true;
                    psi.RedirectStandardOutput = true; psi.RedirectStandardError = true;
                    using (var pr = Process.Start(psi))
                    {
                        pr.StandardOutput.ReadToEnd(); pr.StandardError.ReadToEnd(); pr.WaitForExit();
                        if (pr.ExitCode == 0 && File.Exists(outp))
                        {
                            File.Copy(outp, path, true);
                            File.Delete(outp);
                            return true;
                        }
                    }
                }
                catch { }
            }
            return false;
        }

        private static void WriteUInt32(byte[] b, int off, uint v)
        {
            b[off] = (byte)(v & 0xff); b[off + 1] = (byte)((v >> 8) & 0xff);
            b[off + 2] = (byte)((v >> 16) & 0xff); b[off + 3] = (byte)((v >> 24) & 0xff);
        }

        private static void InjectBlock(string outPath, byte[] block)
        {
            byte[] d = File.ReadAllBytes(outPath);
            int e = FindEocd(d);
            if (e < 0) throw new Exception("输出不是有效 ZIP (找不到 EOCD)");
            uint cd = BitConverter.ToUInt32(d, e + 16);
            if (cd > (uint)d.Length) throw new Exception("CD offset 非法");
            byte[] nd = new byte[d.Length + block.Length];
            Buffer.BlockCopy(d, 0, nd, 0, (int)cd);
            Buffer.BlockCopy(block, 0, nd, (int)cd, block.Length);
            Buffer.BlockCopy(d, (int)cd, nd, (int)cd + block.Length, d.Length - (int)cd);
            int ne = e + block.Length;
            WriteUInt32(nd, ne + 16, cd + (uint)block.Length);
            File.WriteAllBytes(outPath, nd);
        }

        private static void CopyZipWithoutMeta(string modPath, string outPath, List<MetaEntry> meta)
        {
            if (File.Exists(outPath)) File.Delete(outPath);
            using (var fs = new FileStream(outPath, FileMode.Create, FileAccess.ReadWrite))
            using (var zout = new ZipArchive(fs, ZipArchiveMode.Create))
            using (var zin = ZipFile.OpenRead(modPath))
            {
                foreach (var e in zin.Entries)
                {
                    if (IsSigMeta(e.FullName)) continue;
                    bool stored = e.Length == 0 || e.CompressedLength >= e.Length;
                    var ne = zout.CreateEntry(e.FullName, stored ? CompressionLevel.NoCompression : CompressionLevel.Optimal);
                    ne.LastWriteTime = e.LastWriteTime;
                    if (e.FullName.EndsWith("/"))
                    {
                        continue;
                    }
                    using (var src = e.Open())
                    using (var dst = ne.Open())
                    {
                        src.CopyTo(dst);
                    }
                }
                foreach (var m in meta)
                {
                    var ne = zout.CreateEntry(m.Name, CompressionLevel.Optimal);
                    ne.LastWriteTime = m.Mtime;
                    using (var dst = ne.Open()) dst.Write(m.Data, 0, m.Data.Length);
                }
            }
        }

        private sealed class Result
        {
            public List<string> Lines = new List<string>();
            public List<bool> Oks = new List<bool>();
            public List<string> Pairs = new List<string>();
            public List<string> Dropped = new List<string>();
            public int BlockLen;
        }

        private static void DoTransplant(string origPath, string modPath, string outPath, out Result res)
        {
            res = new Result();
            byte[] origBytes = File.ReadAllBytes(origPath);
            byte[] block = GetBlock(origBytes);
            res.BlockLen = block == null ? 0 : block.Length;

            var meta = ReadMeta(origPath);

            res.Dropped = new List<string>();
            using (var z = ZipFile.OpenRead(modPath))
                foreach (var e in z.Entries)
                    if (IsSigMeta(e.FullName)) res.Dropped.Add(e.FullName);

            CopyZipWithoutMeta(modPath, outPath, meta);
            bool aligned = ZipalignFile(outPath);
            if (block != null) InjectBlock(outPath, block);

            res.Lines.Add("剔除目标旧 V1 文件: " + (res.Dropped.Count > 0 ? string.Join(", ", res.Dropped) : "无"));
            res.Lines.Add("zipalign: " + (aligned ? "完成" : "跳过"));
            res.Lines.Add("写入原版 V1 文件: " + meta.Count + " 个");
            res.Lines.Add("写入签名块: " + (block != null ? block.Length + " 字节" : "无 (原版只有V1)"));

            var oi = GetInfo(origPath);
            var ni = GetInfo(outPath);
            res.Pairs = ni.Pairs;

            bool v1ok = true;
            using (var zo = ZipFile.OpenRead(origPath))
            using (var zn = ZipFile.OpenRead(outPath))
            {
                var names = new HashSet<string>(zo.Entries.Select(x => x.FullName));
                foreach (var n in ni.V1)
                {
                    var eo = zo.GetEntry(n); var en = zn.GetEntry(n);
                    if (eo == null || en == null) { v1ok = false; break; }
                    byte[] a = ReadAll(eo), b = ReadAll(en);
                    if (a.Length != b.Length) { v1ok = false; break; }
                    for (int i = 0; i < a.Length; i++) if (a[i] != b[i]) { v1ok = false; break; }
                    if (!v1ok) break;
                }
            }
            res.Oks.Add(v1ok);
            res.Lines.Add("V1 签名文件与原版字节一致");

            bool blkok = (oi.Block == null && ni.Block == null) || (oi.Block != null && ni.Block != null && oi.Block.Length == ni.Block.Length && oi.Block.SequenceEqual(ni.Block));
            res.Oks.Add(blkok);
            res.Lines.Add("签名块与原件逐字节一致");

            res.Oks.Add(string.Join(",", oi.Pairs) == string.Join(",", ni.Pairs));
            res.Lines.Add("签名方案 pair 一致");

            bool zipok = true;
            try
            {
                using (var z = ZipFile.OpenRead(outPath))
                    foreach (var e in z.Entries) { using (var s = e.Open()) { byte[] buf = new byte[81920]; while (s.Read(buf, 0, buf.Length) > 0) { } } }
            }
            catch { zipok = false; }
            res.Oks.Add(zipok);
            res.Lines.Add("ZIP 完整性");
        }

        private static byte[] ReadAll(ZipArchiveEntry e)
        {
            using (var s = e.Open())
            using (var ms = new MemoryStream())
            {
                s.CopyTo(ms);
                return ms.ToArray();
            }
        }

        // ------------------------------------------------------------
        // UI
        // ------------------------------------------------------------

        private static string HumanSize(long n)
        {
            string[] units = {"B", "KB", "MB", "GB"};
            double v = n; int i = 0;
            while (v >= 1024 && i < units.Length - 1) { v /= 1024; i++; }
            return v.ToString("0.0") + " " + units[i];
        }

        private static void ShowTable(List<Info> infos)
        {
            Console.WriteLine();
            Console.WriteLine("  编号  文件名                                大小         V1       签名块");
            for (int i = 0; i < infos.Count; i++)
            {
                var inf = infos[i];
                string nm = System.IO.Path.GetFileName(inf.Path);
                if (nm.Length > 34) nm = nm.Substring(0, 31) + "...";
                string v1 = inf.V1.Count > 0 ? ("有(" + inf.V1.Count + ")") : "无";
                string pairs = inf.Pairs.Count > 0 ? string.Join(",", inf.Pairs.ToArray()) : "无";
                Console.WriteLine("  {0,-4} {1,-36} {2,10}  {3,-8} {4}", i + 1, nm, HumanSize(inf.Size), v1, pairs);
            }
        }

        private static List<Info> CollectApks()
        {
            var dirs = new List<string> { BaseDir, System.IO.Path.Combine(BaseDir, "输入") };
            string cwd = Directory.GetCurrentDirectory();
            if (!string.Equals(cwd.TrimEnd('\\'), BaseDir, StringComparison.OrdinalIgnoreCase)) dirs.Add(cwd);

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var infos = new List<Info>();
            foreach (var d in dirs)
            {
                if (!Directory.Exists(d)) continue;
                var files = Directory.GetFiles(d, "*.apk").OrderBy(x => x, StringComparer.OrdinalIgnoreCase);
                foreach (var f in files)
                {
                    string fn = System.IO.Path.GetFileName(f);
                    if (fn.EndsWith(OutSuffix, StringComparison.Ordinal) || fn.StartsWith("_sig")) continue;
                    string full = System.IO.Path.GetFullPath(f);
                    if (!seen.Add(full)) continue;
                    try { infos.Add(GetInfo(full)); }
                    catch (Exception ex) { Console.WriteLine("  [跳过] " + fn + ": " + ex.Message); }
                }
            }
            return infos;
        }

        private static string Ask(string prompt)
        {
            Console.Write(prompt);
            return Console.ReadLine();
        }

        private static bool PickInteractive(List<Info> infos, out Info orig, out Info mod)
        {
            orig = null; mod = null;
            ShowTable(infos);
            Console.WriteLine();
            string a = Ask("请输入【原版 / 签名来源】的编号 (1-" + infos.Count + "，直接回车取消): ");
            if (string.IsNullOrWhiteSpace(a)) return false;
            int i;
            if (!int.TryParse(a.Trim(), out i) || i < 1 || i > infos.Count) { Console.WriteLine("编号无效。"); return false; }
            orig = infos[i - 1];
            var rest = new List<Info>();
            for (int k = 0; k < infos.Count; k++) if (k != i - 1) rest.Add(infos[k]);
            Console.WriteLine();
            Console.WriteLine("已选原版: " + System.IO.Path.GetFileName(orig.Path));
            for (int k = 0; k < rest.Count; k++)
                Console.WriteLine("  " + (k + 1) + ") " + System.IO.Path.GetFileName(rest[k].Path) + "  [" + (rest[k].Pairs.Count > 0 ? string.Join(",", rest[k].Pairs.ToArray()) : "无签名块") + "]");
            string b = Ask("请输入【改版 / 要被替换签名】的编号 (1-" + rest.Count + "): ");
            int j;
            if (!int.TryParse((b ?? "").Trim(), out j) || j < 1 || j > rest.Count) { Console.WriteLine("编号无效。"); return false; }
            mod = rest[j - 1];
            return true;
        }

        private static string DefaultOut(string modPath)
        {
            string outdir = System.IO.Path.Combine(BaseDir, "输出");
            Directory.CreateDirectory(outdir);
            string stem = System.IO.Path.GetFileNameWithoutExtension(modPath);
            string outp = System.IO.Path.Combine(outdir, stem + OutSuffix);
            if (File.Exists(outp))
                outp = System.IO.Path.Combine(outdir, stem + OutSuffix.Substring(0, OutSuffix.Length - 4) + "_" + DateTime.Now.ToString("MMdd_HHmmss") + ".apk");
            return outp;
        }

        private static void PauseEnd()
        {
            try
            {
                if (!Console.IsInputRedirected) { Console.WriteLine("\n按回车键退出..."); Console.ReadLine(); }
            }
            catch { }
        }

        private static int Main(string[] args)
        {
            try { Console.OutputEncoding = new UTF8Encoding(false); } catch { }
            Console.WriteLine("==============================================================");
            Console.WriteLine("  签名完全替换  —  APK V1 + V2/V3 签名移植");
            Console.WriteLine("==============================================================");

            bool yes = args.Contains("-y") || args.Contains("--yes");
            bool listOnly = args.Contains("--list");
            var argFiles = new List<string>();
            foreach (var a in args)
            {
                if (a.StartsWith("-")) continue;
                argFiles.Add(a);
            }

            if (listOnly)
            {
                var li = CollectApks();
                if (li.Count == 0) { Console.WriteLine("没有找到 .apk 文件。"); return 1; }
                ShowTable(li);
                return 0;
            }

            Info orig = null, mod = null;

            if (argFiles.Count >= 2)
            {
                if (!File.Exists(argFiles[0]) || !File.Exists(argFiles[1]))
                {
                    Console.WriteLine("找不到输入文件。");
                    PauseEnd(); return 1;
                }
                var a = GetInfo(argFiles[0]); var b = GetInfo(argFiles[1]);
                if (a.SourceLike && !b.SourceLike) { orig = a; mod = b; }
                else if (b.SourceLike && !a.SourceLike) { orig = b; mod = a; Console.WriteLine("按签名块判断: 第2个是原版，第1个是改版。"); }
                else { orig = a; mod = b; Console.WriteLine("两个文件都像/都不像签名来源，按参数顺序: 第1个=原版，第2个=改版"); }
            }
            else if (argFiles.Count == 1)
            {
                var inf = GetInfo(argFiles[0]);
                var pool = CollectApks().Where(x => !string.Equals(x.Path, inf.Path, StringComparison.OrdinalIgnoreCase)).ToList();
                if (pool.Count == 1 && inf.SourceLike != pool[0].SourceLike)
                {
                    if (inf.SourceLike) { orig = inf; mod = pool[0]; } else { orig = pool[0]; mod = inf; }
                }
                else
                {
                    var all = CollectApks();
                    if (!PickInteractive(all, out orig, out mod)) { Console.WriteLine("已取消。"); PauseEnd(); return 2; }
                }
            }
            else
            {
                var all = CollectApks();
                if (all.Count == 0)
                {
                    Console.WriteLine("\n没有找到 .apk 文件。请把【原版.apk】和【改版.apk】放到本文件夹后再运行。");
                    PauseEnd(); return 1;
                }
                if (all.Count == 2)
                {
                    var srcs = all.Where(x => x.SourceLike).ToList();
                    if (srcs.Count == 1)
                    {
                        orig = srcs[0]; mod = all.First(x => !ReferenceEquals(x, orig));
                        Console.WriteLine("\n自动识别: 有 v2/v3 签名块的是原版，另一个是改版。");
                    }
                    else if (!PickInteractive(all, out orig, out mod)) { Console.WriteLine("已取消。"); PauseEnd(); return 2; }
                }
                else if (!PickInteractive(all, out orig, out mod)) { Console.WriteLine("已取消。"); PauseEnd(); return 2; }
            }

            if (orig == null || mod == null) { PauseEnd(); return 2; }
            if (string.Equals(orig.Path, mod.Path, StringComparison.OrdinalIgnoreCase)) { Console.WriteLine("原版和改版不能是同一个文件。"); PauseEnd(); return 1; }

            string outPath = argFiles.Count >= 3 ? System.IO.Path.GetFullPath(argFiles[2]) : DefaultOut(mod.Path);
            if (string.Equals(outPath, orig.Path, StringComparison.OrdinalIgnoreCase) || string.Equals(outPath, mod.Path, StringComparison.OrdinalIgnoreCase))
            { Console.WriteLine("输出路径不能覆盖输入文件，请换个输出名。"); PauseEnd(); return 1; }
            string od = System.IO.Path.GetDirectoryName(outPath);
            if (!string.IsNullOrEmpty(od)) Directory.CreateDirectory(od);

            Console.WriteLine();
            Console.WriteLine("  原版(签名来源): " + orig.Path);
            Console.WriteLine("     大小 " + HumanSize(orig.Size) + " | V1: " + (orig.V1.Count > 0 ? orig.V1.Count + " 个" : "无") + " | 签名块: " + (orig.Pairs.Count > 0 ? string.Join(",", orig.Pairs.ToArray()) : "无"));
            Console.WriteLine("  改版(目标):     " + mod.Path);
            Console.WriteLine("     大小 " + HumanSize(mod.Size) + " | V1: " + (mod.V1.Count > 0 ? mod.V1.Count + " 个" : "无") + " | 签名块: " + (mod.Pairs.Count > 0 ? string.Join(",", mod.Pairs.ToArray()) : "无"));
            Console.WriteLine("  输出:           " + outPath);
            Console.WriteLine();
            if (!orig.SourceLike) Console.WriteLine("  [注意] 原版里没有 v2/v3 签名块，只能移植 V1。");
            if (!yes)
            {
                string ans = Ask("确认执行? [回车=继续 / n=取消]: ");
                if (ans != null && ans.Trim().ToLowerInvariant().StartsWith("n")) { Console.WriteLine("已取消。"); PauseEnd(); return 2; }
            }

            Console.WriteLine("\n执行中 ...");
            try
            {
                Result res;
                DoTransplant(orig.Path, mod.Path, outPath, out res);
                foreach (var l in res.Lines) Console.WriteLine("  " + l);

                Console.WriteLine("\n验证:");
                bool allok = true;
                string[] labels = { "V1 签名文件与原版字节一致", "签名块与原件逐字节一致", "签名方案 pair 一致", "ZIP 完整性" };
                for (int i = 0; i < res.Oks.Count; i++)
                {
                    if (!res.Oks[i]) allok = false;
                    Console.WriteLine("  [" + (res.Oks[i] ? "PASS" : "FAIL") + "] " + labels[i]);
                }
                Console.WriteLine("\n  输出: " + outPath);
                Console.WriteLine("  签名方案: " + (res.Pairs.Count > 0 ? string.Join(", ", res.Pairs.ToArray()) : "仅 V1"));
                if (allok)
                {
                    Console.WriteLine("\n完成。把输出文件拿去装即可（需要核心破解开着）。");
                    Console.WriteLine("注: apksigner verify 会报 digest mismatch —— 没有原私钥时的必然，正常。");
                }
                else Console.WriteLine("\n有检查未通过，请勿使用该文件。");
                PauseEnd();
                return allok ? 0 : 1;
            }
            catch (Exception ex)
            {
                Console.WriteLine("\n[失败] " + ex.GetType().Name + ": " + ex.Message);
                PauseEnd();
                return 1;
            }
        }
    }
}
