using System;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

namespace Kagishiro.WindowsPreview
{
    public sealed class Artifact
    {
        public string name { get; set; }
        public string sha256 { get; set; }
        public long bytes { get; set; }
    }

    public sealed class ReleaseManifest
    {
        public string format { get; set; }
        public string project { get; set; }
        public string version { get; set; }
        public string protocol { get; set; }
        public string platform { get; set; }
        public string commit { get; set; }
        public string sourceTree { get; set; }
        public Artifact setup { get; set; }
        public Artifact plugin { get; set; }
    }

    public sealed class PluginMetadata
    {
        public string version { get; set; }
        public string protocol { get; set; }
    }

    // No certificate-store modifications, chain discovery or online revocation.
    // The separately approved SHA-256 identifies the exact signing certificate.
    public static class ReleaseGate
    {
        private const string Format = "kagishiro.windows-local-preview.v1";
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);

        private static void Require(bool condition, string reason)
        {
            if (!condition) throw new InvalidDataException(reason);
        }

        private static bool Hex(string s, int length)
        {
            return s != null && s.Length == length && Regex.IsMatch(s, @"\A[0-9a-fA-F]+\z");
        }

        private static string Digest(Stream input)
        {
            using (var sha = SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(input)).Replace("-", "").ToLowerInvariant();
        }

        public static string Sha256File(string path)
        {
            using (var file = File.OpenRead(path)) return Digest(file);
        }

        private static byte[] SmallFile(string path, int limit)
        {
            using (var file = File.OpenRead(path))
            {
                Require(file.Length > 0 && file.Length <= limit, "METADATA_SIZE");
                using (var reader = new BinaryReader(file)) return reader.ReadBytes((int)file.Length);
            }
        }

        private static T Parse<T>(byte[] bytes)
        {
            return new JavaScriptSerializer { MaxJsonLength = 65536, RecursionLimit = 16 }
                .Deserialize<T>(Utf8.GetString(bytes));
        }

        private static void CheckArtifact(Artifact artifact, string path, string expectedName)
        {
            Require(artifact != null && artifact.name == expectedName && artifact.bytes > 0 &&
                Hex(artifact.sha256, 64), "MANIFEST_ARTIFACT_INVALID");
            Require(String.Equals(Path.GetFileName(path), expectedName, StringComparison.OrdinalIgnoreCase),
                "ARTIFACT_NAME_MISMATCH");
        }

        private static ReleaseManifest Authenticate(string path, string pin, string version, string protocol)
        {
            string directory = Path.GetDirectoryName(Path.GetFullPath(path));
            byte[] manifest = SmallFile(path, 65536);
            byte[] der = SmallFile(Path.Combine(directory, "publisher.cer"), 16384);
            string signPin;
            using (var ms = new MemoryStream(der)) signPin = Digest(ms);
            Require(Hex(pin, 64) && String.Equals(pin, signPin, StringComparison.OrdinalIgnoreCase),
                "SIGNER_PIN_MISMATCH");
            byte[] signature = SmallFile(Path.Combine(directory, "release-manifest.sig"), 2048);
            using (var cert = new X509Certificate2(der))
            using (var rsa = cert.GetRSAPublicKey())
            {
                Require(cert.NotBefore.ToUniversalTime() <= DateTime.UtcNow &&
                    DateTime.UtcNow <= cert.NotAfter.ToUniversalTime(), "CERTIFICATE_OUTSIDE_VALIDITY");
                Require(rsa != null && rsa.KeySize >= 2048 && rsa.VerifyData(manifest, signature,
                    HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1), "MANIFEST_SIGNATURE_INVALID");
            }
            var m = Parse<ReleaseManifest>(manifest);
            Require(m != null && m.format == Format && m.project == "kagishiro" && m.platform == "windows-x64",
                "MANIFEST_CONTEXT_INVALID");
            Require(!String.IsNullOrEmpty(version) && Regex.IsMatch(version, @"\A[0-9A-Za-z.-]{1,64}\z") &&
                m.version == version && !String.IsNullOrEmpty(protocol) && m.protocol == protocol,
                "RELEASE_VERSION_OR_PROTOCOL_MISMATCH");
            Require(Hex(m.commit, 40) && Hex(m.sourceTree, 64), "SOURCE_IDENTITY_INVALID");
            return m;
        }

        private static void VerifyStream(FileStream file, Artifact artifact, string role)
        {
            Require(file.Length == artifact.bytes && String.Equals(Digest(file), artifact.sha256,
                StringComparison.OrdinalIgnoreCase), role + "_DIGEST_MISMATCH");
            file.Position = 0;
        }

        private static void CheckPlugin(Stream stream, ReleaseManifest manifest)
        {
            using (var zip = new ZipArchive(stream, ZipArchiveMode.Read, true))
            {
                ZipArchiveEntry metadata = null;
                foreach (var entry in zip.Entries)
                {
                    if (!String.Equals(entry.FullName, "metadata.json", StringComparison.OrdinalIgnoreCase)) continue;
                    Require(metadata == null && entry.FullName == "metadata.json", "PLUGIN_METADATA_AMBIGUOUS");
                    metadata = entry;
                }
                Require(metadata != null && metadata.Length > 0 && metadata.Length <= 65536, "PLUGIN_METADATA_INVALID");
                using (var reader = new BinaryReader(metadata.Open()))
                {
                    var obj = Parse<PluginMetadata>(reader.ReadBytes((int)metadata.Length));
                    Require(obj != null && obj.version == manifest.version && obj.protocol == manifest.protocol,
                        "PLUGIN_INCOMPATIBLE");
                }
            }
            stream.Position = 0;
        }

        private static ReleaseManifest Check(string manifestPath, string setupPath, string pluginPath, string pin,
            string version, string protocol, string stagingDirectory, out string staged)
        {
            staged = null;
            var manifest = Authenticate(manifestPath, pin, version, protocol);
            CheckArtifact(manifest.setup, setupPath, "Kagishiro-" + version + "-windows-x64-setup.exe");
            CheckArtifact(manifest.plugin, pluginPath, "Kagishiro-" + version + "-chrome-offline.zip");
            using (var setup = File.OpenRead(setupPath))
            using (var plugin = File.OpenRead(pluginPath))
            {
                VerifyStream(setup, manifest.setup, "SETUP");
                VerifyStream(plugin, manifest.plugin, "PLUGIN");
                CheckPlugin(plugin, manifest);
                if (stagingDirectory != null)
                {
                    Directory.CreateDirectory(stagingDirectory);
                    string candidate = Path.Combine(stagingDirectory, Guid.NewGuid().ToString("N") + ".zip");
                    using (var output = new FileStream(candidate, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    {
                        try { plugin.CopyTo(output); }
                        catch { output.Dispose(); File.Delete(candidate); throw; }
                    }
                    staged = candidate;
                }
            }
            return manifest;
        }

        public static ReleaseManifest Verify(string manifestPath, string setupPath, string pluginPath,
            string trustedSignerSha256, string expectedVersion, string expectedProtocol)
        {
            string ignored;
            return Check(manifestPath, setupPath, pluginPath, trustedSignerSha256, expectedVersion,
                expectedProtocol, null, out ignored);
        }

        public static string VerifyAndStagePlugin(string manifestPath, string setupExePath, string selectedZipPath,
            string trustedSignerSha256, string expectedVersion, string expectedProtocol, string stagingDirectory,
            out string expectedZipDigest)
        {
            if (String.IsNullOrWhiteSpace(stagingDirectory)) throw new ArgumentException("Missing staging directory");
            string candidate;
            var manifest = Check(manifestPath, setupExePath, selectedZipPath, trustedSignerSha256, expectedVersion,
                expectedProtocol, stagingDirectory, out candidate);
            expectedZipDigest = manifest.plugin.sha256;
            return candidate;
        }

        public static string VerifyAndStagePlugin(string manifestPath, string setupExePath, string selectedZipPath,
            string trustedSignerSha256, string expectedVersion, string expectedProtocol, string stagingDirectory)
        {
            string ignored;
            return VerifyAndStagePlugin(manifestPath, setupExePath, selectedZipPath, trustedSignerSha256,
                expectedVersion, expectedProtocol, stagingDirectory, out ignored);
        }
    }
}
