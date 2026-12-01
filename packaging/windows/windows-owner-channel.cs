using System;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace SyncExtend.Windows
{
    // A deserialized receipt cannot construct this owner or its original
    // stdin channel. Only this invocation's Process.Start reaches the factory.
    public sealed class OwnerProcess
    {
        private OwnerProcess(Process original, OwnerChannel stdout, Task<OwnerCapture> stderr)
        {
            Original = original;
            Stdout = stdout;
            Stderr = stderr;
        }
        public Process Original { get; private set; }
        public OwnerChannel Stdout { get; private set; }
        public Task<OwnerCapture> Stderr { get; private set; }
        public Task<OwnerCapture> FailedStartStdout { get; private set; }
        public SafeProcessHandle OriginalProcessHandle { get; private set; }
        public Exception InitializationFailure { get; private set; }
        public Exception FailedStartInputFailure { get; private set; }
        public Exception FailedStartStdoutFailure { get; private set; }
        public Exception FailedStartStderrFailure { get; private set; }
        private StreamWriter originalInput;
        private Stream originalOutput;
        private Stream originalError;

        public static OwnerProcess Start(string image, string[] arguments)
        {
            OwnerProcess owner = StartOriginal(image, arguments);
            owner.InitializeChannels();
            return owner;
        }

        // Keep these acquisition phases internal: the public factory never
        // publishes an owner whose channels have not been initialized.
        internal static OwnerProcess StartOriginal(string image, string[] arguments)
        {
            var info = new ProcessStartInfo();
            info.FileName = Path.GetFullPath(image);
            info.WorkingDirectory = Path.GetDirectoryName(info.FileName);
            info.UseShellExecute = false;
            info.CreateNoWindow = true;
            info.RedirectStandardInput = true;
            info.RedirectStandardOutput = true;
            info.RedirectStandardError = true;
            foreach (string argument in arguments) info.ArgumentList.Add(argument);
            // Allocate the transfer object before a child can exist.
            var owner = new OwnerProcess(null, null, null);
            owner.Original = Process.Start(info);
            if (owner.Original == null)
                throw new InvalidOperationException("The original owner process did not start.");
            try
            {
                owner.OriginalProcessHandle = owner.Original.SafeHandle;
                owner.originalInput = owner.Original.StandardInput;
                owner.originalOutput = owner.Original.StandardOutput.BaseStream;
                owner.originalError = owner.Original.StandardError.BaseStream;
                return owner;
            }
            catch (Exception failure)
            {
                owner.RetainFailedStart(failure);
                throw;
            }
        }

        private bool channelInitializationAttempted;
        internal void InitializeChannels()
        {
            if (channelInitializationAttempted)
                throw new InvalidOperationException("The original owner channels cannot be initialized twice.");
            channelInitializationAttempted = true;
            try
            {
                Stdout = new OwnerChannel(originalOutput, 1048576);
                Stderr = OwnerChannel.DrainHashAsync(originalError);
            }
            catch (Exception failure)
            {
                RetainFailedStart(failure);
                throw;
            }
        }

        private void RetainFailedStart(Exception failure)
        {
            // All resources remain attached to this same typed owner. A failed
            // read is retained as a failed task and never converted into EOF.
            InitializationFailure = failure;
            failure.Data["SyncExtendOriginalProtectedProcess"] = this;
            try { CloseInput(); }
            catch (Exception closeFailure) { FailedStartInputFailure = closeFailure; }
            try
            {
                if (originalOutput == null) originalOutput = Original.StandardOutput.BaseStream;
                if (FailedStartStdout == null)
                    FailedStartStdout = Stdout == null
                        ? OwnerChannel.DrainHashAsync(originalOutput) : Stdout.DrainAsync();
            }
            catch (Exception stdoutFailure) { FailedStartStdoutFailure = stdoutFailure; }
            try
            {
                if (originalError == null) originalError = Original.StandardError.BaseStream;
                if (Stderr == null) Stderr = OwnerChannel.DrainHashAsync(originalError);
            }
            catch (Exception stderrFailure) { FailedStartStderrFailure = stderrFailure; }
        }

        public async Task WriteJsonLineAsync(string json)
        {
            if (json == null || json.IndexOf('\r') >= 0 || json.IndexOf('\n') >= 0)
                throw new InvalidDataException("Use one JSON control request.");
            byte[] bytes = new UTF8Encoding(false, true).GetBytes(json + "\n");
            if (bytes.Length > 4096)
                throw new InvalidDataException("The original owner request exceeds its byte limit.");
            // Write the original stdin bytes directly; no shell or console
            // encoding participates in the protected owner protocol.
            await Original.StandardInput.BaseStream.WriteAsync(bytes, 0, bytes.Length).ConfigureAwait(false);
            await Original.StandardInput.BaseStream.FlushAsync().ConfigureAwait(false);
        }

        public void CloseInput()
        {
            if (originalInput == null) originalInput = Original.StandardInput;
            originalInput.Close();
        }
    }

    public sealed class OwnerFrame
    {
        internal OwnerFrame(string json, int wireBytes, string wireSha256)
        {
            Json = json;
            WireBytes = wireBytes;
            WireSha256 = wireSha256;
        }
        public string Json { get; private set; }
        public int WireBytes { get; private set; }
        public string WireSha256 { get; private set; }
    }

    public sealed class OwnerCapture
    {
        internal OwnerCapture(long bytes, string sha256) { Bytes = bytes; Sha256 = sha256; }
        public long Bytes { get; private set; }
        public string Sha256 { get; private set; }
    }

    // This channel owns the original stdout stream. Each read is bounded, and
    // raw bytes are hashed before decoding; no protected content is logged.
    public sealed class OwnerChannel : IDisposable
    {
        private readonly Stream stream;
        private readonly int maxFrameBytes;
        private readonly byte[] buffer = new byte[4096];
        private readonly SemaphoreSlim reader;
        private readonly IncrementalHash hash;
        private readonly UTF8Encoding utf8 = new UTF8Encoding(false, true);
        private int available, offset;
        private long total;
        private bool eof, disposed;
        public OwnerCapture Capture { get; private set; }

        public OwnerChannel(Stream originalStdout, int maximumFrameBytes)
        {
            if (maximumFrameBytes < 1 || maximumFrameBytes > 1048576)
                throw new ArgumentOutOfRangeException("maximumFrameBytes");
            if (originalStdout == null) throw new ArgumentNullException("originalStdout");
            if (!originalStdout.CanRead)
                throw new ObjectDisposedException("originalStdout", "The original owner stdout is not readable.");
            stream = originalStdout;
            maxFrameBytes = maximumFrameBytes;
            reader = new SemaphoreSlim(1, 1);
            try { hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256); }
            catch { reader.Dispose(); throw; }
        }

        public async Task<OwnerFrame> ReadNextAsync()
        {
            await reader.WaitAsync().ConfigureAwait(false);
            try
            {
                EnsureOpen();
                using (var line = new MemoryStream())
                {
                    while (true)
                    {
                        if (offset == available && !await FillAsync().ConfigureAwait(false))
                        {
                            if (line.Length != 0)
                                throw new InvalidDataException("The original owner closed an incomplete JSONL frame.");
                            return null;
                        }
                        byte value = buffer[offset++];
                        line.WriteByte(value);
                        if (line.Length > maxFrameBytes + 2L)
                            throw new InvalidDataException("The original owner JSONL frame exceeds its byte limit.");
                        if (value != 10) continue;
                        byte[] bytes = line.ToArray();
                        int length = bytes.Length - 1;
                        if (length > 0 && bytes[length - 1] == 13) length--;
                        if (length > maxFrameBytes)
                            throw new InvalidDataException("The original owner JSONL payload exceeds its byte limit.");
                        string json = utf8.GetString(bytes, 0, length);
                        string digest;
                        using (var frameHash = SHA256.Create())
                            digest = Hex(frameHash.ComputeHash(bytes));
                        return new OwnerFrame(json, bytes.Length, digest);
                    }
                }
            }
            finally { reader.Release(); }
        }

        public async Task<OwnerCapture> DrainAsync()
        {
            await reader.WaitAsync().ConfigureAwait(false);
            try
            {
                EnsureOpen();
                // FillAsync already hashed every byte in this original read.
                offset = available;
                while (await FillAsync().ConfigureAwait(false)) offset = available;
                return Capture;
            }
            finally { reader.Release(); }
        }

        private async Task<bool> FillAsync()
        {
            if (eof) return false;
            available = await stream.ReadAsync(buffer, 0, buffer.Length).ConfigureAwait(false);
            offset = 0;
            if (available == 0)
            {
                eof = true;
                Capture = new OwnerCapture(total, Hex(hash.GetHashAndReset()));
                return false;
            }
            total = checked(total + available);
            hash.AppendData(buffer, 0, available);
            return true;
        }

        public static async Task<OwnerCapture> DrainHashAsync(Stream originalStderr)
        {
            using (var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
            {
                var bytes = new byte[4096];
                long total = 0;
                int count;
                while ((count = await originalStderr.ReadAsync(bytes, 0, bytes.Length).ConfigureAwait(false)) != 0)
                {
                    total = checked(total + count);
                    digest.AppendData(bytes, 0, count);
                }
                return new OwnerCapture(total, Hex(digest.GetHashAndReset()));
            }
        }

        private static string Hex(byte[] bytes)
        {
            var result = new StringBuilder(bytes.Length * 2);
            foreach (byte value in bytes) result.Append(value.ToString("x2"));
            return result.ToString();
        }

        private void EnsureOpen()
        {
            if (disposed) throw new ObjectDisposedException("OwnerChannel");
        }

        public void Dispose()
        {
            if (disposed) return;
            if (!eof) throw new InvalidOperationException("The original owner stdout EOF remains unverified.");
            disposed = true;
            hash.Dispose();
            reader.Dispose();
            // The original Process disposes its streams after both captures
            // and the original process wait have actually completed.
        }
    }
}
