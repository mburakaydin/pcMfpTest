using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace pcMfpTest
{
    // ---- Error types -------------------------------------------------------

    public interface IMifarePlusChannel
    {
        byte[] Transceive(byte[] command);
    }

    public class MifarePlusException : Exception
    {
        public MifarePlusException(string message) : base(message) { }
    }

    public class InvalidResponseStatusException : MifarePlusException
    {
        public int Status { get; }

        public InvalidResponseStatusException(int status)
            : base($"Invalid response status: 0x{status:X2}")
        {
            Status = status;
        }
    }

    public class InvalidMacException : MifarePlusException
    {
        public InvalidMacException() : base("Invalid MAC") { }
    }

    public class LengthMismatchException : MifarePlusException
    {
        public int Expected { get; }
        public int Actual { get; }

        public LengthMismatchException(int expected, int actual)
            : base($"Length mismatch: expected={expected} actual={actual}")
        {
            Expected = expected;
            Actual = actual;
        }
    }

    public class CryptoErrorException : MifarePlusException
    {
        public CryptoErrorException(string msg) : base($"Crypto error: {msg}") { }
    }

    public class InvalidInputException : MifarePlusException
    {
        public InvalidInputException(string msg) : base($"Invalid input: {msg}") { }
    }

    // ---- Session struct ----------------------------------------------------

    public class FirstAuthResult
    {
        public int WCtr { get; set; }   // 0..0xFFFF
        public int RCtr { get; set; }
        public byte[] Ti { get; set; } = Array.Empty<byte>();
        public byte[] KeyEnc { get; set; } = Array.Empty<byte>();
        public byte[] KeyMac { get; set; } = Array.Empty<byte>();
    }

    // ---- Controller --------------------------------------------------------

    public class MifarePlusController
    {
        private readonly IMifarePlusChannel _channel;
        private readonly RandomNumberGenerator _rng = RandomNumberGenerator.Create();

        private FirstAuthResult _session = new FirstAuthResult();

        public MifarePlusController(IMifarePlusChannel channel)
        {
            _channel = channel;
        }

        // PUBLIC: First authentication (mfpFirstAuth)

        public FirstAuthResult FirstAuth(byte[] key, int keyNumber)
        {
            if (key == null || key.Length != 16)
                throw new InvalidInputException("key must be 16 bytes (AES-128)");

            byte[] sendBuf = new byte[256];
            byte[] receiveBuf = new byte[256];

            byte[] randA = new byte[16];
            byte[] randB = new byte[16];

            int wCtr = 0;
            int rCtr = 0;

            // --- First command: 0x70 (request random B) ---
            int pos = 0;
            sendBuf[pos++] = 0x70;
            sendBuf[pos++] = (byte)(keyNumber & 0x00FF);
            sendBuf[pos++] = (byte)((keyNumber >> 8) & 0x00FF);
            sendBuf[pos++] = 0x06;
            for (int i = 0; i < 6; i++)
                sendBuf[pos++] = 0x00;

            wCtr = 0;
            rCtr = 0;

            byte[] cmd1 = new byte[pos];
            Array.Copy(sendBuf, cmd1, pos);

            byte[] resp1 = Transceive(cmd1);
            Array.Copy(resp1, receiveBuf, resp1.Length);
            int receivedBytes1 = resp1.Length;

            if (receivedBytes1 < 1)
                throw new InvalidResponseStatusException(0x00);

            if (receiveBuf[0] != 0x90)
                throw new InvalidResponseStatusException(receiveBuf[0] & 0xFF);

            if (receivedBytes1 < 1 + 16)
                throw new LengthMismatchException(17, receivedBytes1);

            byte[] encRandB = new byte[16];
            Array.Copy(receiveBuf, 1, encRandB, 0, 16);

            // Local auth1
            byte[] auth1Out = FirstAuth1(key, randA, randB, encRandB);

            // --- Second command: 0x72 + 32 bytes from auth1Out ---
            pos = 0;
            sendBuf[pos++] = 0x72;
            foreach (var b in auth1Out)
                sendBuf[pos++] = b;

            byte[] cmd2 = new byte[pos];
            Array.Copy(sendBuf, cmd2, pos);

            byte[] resp2 = Transceive(cmd2);
            Array.Copy(resp2, receiveBuf, resp2.Length);
            int receivedBytes2 = resp2.Length;

            if (receivedBytes2 < 1)
                throw new InvalidResponseStatusException(0x00);

            if (receiveBuf[0] != 0x90)
                throw new InvalidResponseStatusException(receiveBuf[0] & 0xFF);

            if (receivedBytes2 < 1 + 32)
                throw new LengthMismatchException(33, receivedBytes2);

            byte[] auth2In = new byte[32];
            Array.Copy(receiveBuf, 1, auth2In, 0, 32);
            byte[] auth2Out = FirstAuth2(key, randA, randB, auth2In);

            if (auth2Out.Length != 36)
                throw new LengthMismatchException(36, auth2Out.Length);

            byte[] ti = new byte[4];
            byte[] keyEnc = new byte[16];
            byte[] keyMac = new byte[16];

            Array.Copy(auth2Out, 0, ti, 0, 4);
            Array.Copy(auth2Out, 4, keyEnc, 0, 16);
            Array.Copy(auth2Out, 20, keyMac, 0, 16);

            wCtr = 0;
            rCtr = 0;

            var session = new FirstAuthResult
            {
                WCtr = wCtr,
                RCtr = rCtr,
                Ti = ti,
                KeyEnc = keyEnc,
                KeyMac = keyMac
            };

            _session = session;
            return session;
        }

        // Low-level transceive
        private byte[] Transceive(byte[] cmd)
        {
            if (cmd == null || cmd.Length == 0)
                throw new InvalidInputException("Empty command to tag");

            return _channel.Transceive(cmd);
        }

        // ---- FirstAuth1 -----------------------------------------------------

        private byte[] FirstAuth1(
            byte[] key,
            byte[] randA,    // out
            byte[] randB,    // out
            byte[] encRandB  // in
        )
        {
            if (key.Length != 16)
                throw new InvalidInputException("key must be 16 bytes");
            if (encRandB.Length != 16)
                throw new InvalidInputException("encRandB must be 16 bytes");
            if (randA.Length != 16 || randB.Length != 16)
                throw new InvalidInputException("randA/randB must be 16 bytes");

            // generate 16-byte random A
            _rng.GetBytes(randA);

            byte[] ivZero = new byte[16];

            // AES-CBC decrypt encRandB
            byte[] decrypted = AesCbcDecrypt(key, ivZero, encRandB);
            Array.Copy(decrypted, randB, 16);

            // tempRandB = randB shifted left 1 byte
            byte[] tempRandB = (byte[])randB.Clone();
            byte extra = tempRandB[0];
            for (int i = 0; i < 15; i++)
                tempRandB[i] = tempRandB[i + 1];
            tempRandB[15] = extra;

            // data = randA || tempRandB
            byte[] data = new byte[32];
            Array.Copy(randA, 0, data, 0, 16);
            Array.Copy(tempRandB, 0, data, 16, 16);

            return AesCbcEncrypt(key, ivZero, data); // 32 bytes
        }

        // ---- FirstAuth2 -----------------------------------------------------

        private byte[] FirstAuth2(
            byte[] key,
            byte[] randA,
            byte[] randB,
            byte[] input     // 32 bytes
        )
        {
            if (key.Length != 16)
                throw new InvalidInputException("key must be 16 bytes");
            if (randA.Length != 16 || randB.Length != 16)
                throw new InvalidInputException("randA/randB must be 16 bytes");
            if (input.Length != 32)
                throw new InvalidInputException("input must be 32 bytes");

            byte[] ivZero = new byte[16];
            byte[] data = AesCbcDecrypt(key, ivZero, input); // 32 bytes

            // extra = data[19]; shift data[4..19] right by 1
            byte extra = data[19];
            int i = 19;
            while (i > 4)
            {
                data[i] = data[i - 1];
                i--;
            }
            data[4] = extra;

            // check randA'
            byte[] randAprime = new byte[16];
            Array.Copy(data, 4, randAprime, 0, 16);
            if (!BytesEqual(randAprime, randA))
                throw new InvalidInputException("randA mismatch in firstAuth2");

            byte[] result = new byte[36];

            // TI = data[0..3]
            Array.Copy(data, 0, result, 0, 4);

            // KEY_ENC
            byte[] keyEnc = new byte[16];

            for (int j = 0; j < 5; j++)
                keyEnc[j] = randA[11 + j];

            for (int j = 0; j < 5; j++)
                keyEnc[5 + j] = randB[11 + j];

            for (int j = 0; j < 5; j++)
                keyEnc[10 + j] = (byte)(randA[4 + j] ^ randB[4 + j]);

            keyEnc[15] = 0x11;

            byte[] encKeyEnc = AesCbcEncrypt(key, ivZero, keyEnc);
            Array.Copy(encKeyEnc, 0, result, 4, 16);

            // KEY_MAC
            byte[] keyMac = new byte[16];
            for (int j = 0; j < 5; j++)
                keyMac[j] = randA[7 + j];

            for (int j = 0; j < 5; j++)
                keyMac[5 + j] = randB[7 + j];

            for (int j = 0; j < 5; j++)
                keyMac[10 + j] = (byte)(randA[j] ^ randB[j]);

            keyMac[15] = 0x22;

            byte[] encKeyMac = AesCbcEncrypt(key, ivZero, keyMac);
            Array.Copy(encKeyMac, 0, result, 20, 16);

            return result;
        }

        // ---- Read (mfpRead) -------------------------------------------------

        public byte[] ReadBlocks(int blockNumber, int blockCount)
        {
            if (_session.Ti == null || _session.Ti.Length != 4)
                throw new InvalidInputException("TI must be 4 bytes");
            if (_session.KeyMac == null || _session.KeyMac.Length != 16)
                throw new InvalidInputException("keyMac must be 16 bytes");

            byte[] macSendBuf = new byte[4096];
            byte[] sendBuf = new byte[128];
            byte[] receiveBuf = new byte[4096];

            int sentBytes = 0;

            // Command header
            sendBuf[sentBytes++] = 0x33;
            sendBuf[sentBytes++] = (byte)(blockNumber & 0x00FF);
            sendBuf[sentBytes++] = (byte)((blockNumber >> 8) & 0x00FF);
            sendBuf[sentBytes++] = (byte)blockCount;

            // --- Calculate CMAC (request) ---
            macSendBuf[0] = 0x33;
            macSendBuf[1] = (byte)(_session.RCtr & 0x00FF);
            macSendBuf[2] = (byte)((_session.RCtr >> 8) & 0x00FF);
            macSendBuf[3] = _session.Ti[0];
            macSendBuf[4] = _session.Ti[1];
            macSendBuf[5] = _session.Ti[2];
            macSendBuf[6] = _session.Ti[3];
            macSendBuf[7] = (byte)(blockNumber & 0x00FF);
            macSendBuf[8] = (byte)((blockNumber >> 8) & 0x00FF);
            macSendBuf[9] = (byte)blockCount;

            byte[] macReq = AesCmac(_session.KeyMac, Slice(macSendBuf, 0, 10));

            // append 8 odd CMAC bytes
            for (int idx = 0; idx < 16; idx++)
            {
                if ((idx % 2) == 1)
                    sendBuf[sentBytes++] = macReq[idx];
            }

            byte[] cmd = Slice(sendBuf, 0, sentBytes);
            byte[] resp = Transceive(cmd);
            Array.Copy(resp, receiveBuf, resp.Length);
            int receivedBytes = resp.Length;

            _session.RCtr = (_session.RCtr + 1) & 0xFFFF;

            if (receivedBytes < 1)
                throw new InvalidResponseStatusException(0x00);
            if (receiveBuf[0] != 0x90)
                throw new InvalidResponseStatusException(receiveBuf[0] & 0xFF);

            int dataLen = receivedBytes - 9; // SC + 8-byte MAC
            int expectedLen = blockCount * 16;
            if (dataLen != expectedLen)
                throw new LengthMismatchException(expectedLen, dataLen);

            // --- Check MAC on response ---
            macSendBuf[0] = receiveBuf[0];
            macSendBuf[1] = (byte)(_session.RCtr & 0x00FF);
            macSendBuf[2] = (byte)((_session.RCtr >> 8) & 0x00FF);
            // bytes 3..9: TI + block info from request still in buffer

            int dataStart = 1;
            int dataEnd = 1 + dataLen;
            byte[] respDataSlice = Slice(receiveBuf, dataStart, dataLen);
            Array.Copy(respDataSlice, 0, macSendBuf, 10, dataLen);

            int macMsgLen = 10 + dataLen;
            byte[] macResp = AesCmac(_session.KeyMac, Slice(macSendBuf, 0, macMsgLen));

            int macStart = receivedBytes - 8;
            for (int idx = 0; idx < 16; idx++)
            {
                if ((idx % 2) == 1)
                {
                    if (receiveBuf[macStart] != macResp[idx])
                        throw new InvalidMacException();
                    macStart++;
                }
            }

            // MAC ok
            return Slice(receiveBuf, 1, dataLen);
        }

        // ---- AES helpers ----------------------------------------------------

        private static byte[] AesCbcEncrypt(byte[] key, byte[] iv, byte[] input)
        {
            try
            {
                using var aes = Aes.Create();
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.None;
                aes.Key = key;
                aes.IV = iv;

                using var encryptor = aes.CreateEncryptor();
                return encryptor.TransformFinalBlock(input, 0, input.Length);
            }
            catch (Exception ex)
            {
                throw new CryptoErrorException("AES CBC encrypt failed: " + ex.Message);
            }
        }

        private static byte[] AesCbcDecrypt(byte[] key, byte[] iv, byte[] input)
        {
            try
            {
                using var aes = Aes.Create();
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.None;
                aes.Key = key;
                aes.IV = iv;

                using var decryptor = aes.CreateDecryptor();
                return decryptor.TransformFinalBlock(input, 0, input.Length);
            }
            catch (Exception ex)
            {
                throw new CryptoErrorException("AES CBC decrypt failed: " + ex.Message);
            }
        }

        // AES-ECB (single block) used for CMAC
        private static byte[] AesEcbEncryptBlock(byte[] key, byte[] block)
        {
            if (block.Length != 16)
                throw new ArgumentException("Block must be 16 bytes", nameof(block));

            try
            {
                using var aes = Aes.Create();
                aes.Mode = CipherMode.ECB;
                aes.Padding = PaddingMode.None;
                aes.Key = key;

                using var encryptor = aes.CreateEncryptor();
                return encryptor.TransformFinalBlock(block, 0, 16);
            }
            catch (Exception ex)
            {
                throw new CryptoErrorException("AES ECB encrypt failed: " + ex.Message);
            }
        }

        // ---- AES-CMAC (RFC 4493) -------------------------------------------

        private static byte[] AesCmac(byte[] key, byte[] message)
        {
            const int blockSize = 16;
            byte rb = 0x87;

            static byte[] LeftShiftOne(byte[] block)
            {
                var outBuf = new byte[block.Length];
                int carry = 0;
                for (int i = block.Length - 1; i >= 0; i--)
                {
                    int v = block[i] & 0xFF;
                    outBuf[i] = (byte)((v << 1) | carry);
                    carry = (v >> 7) & 0x01;
                }
                return outBuf;
            }

            byte[] zeroBlock = new byte[blockSize];
            byte[] L = AesEcbEncryptBlock(key, zeroBlock);

            byte[] k1 = LeftShiftOne(L);
            if ((L[0] & 0x80) != 0)
                k1[blockSize - 1] ^= rb;

            byte[] k2 = LeftShiftOne(k1);
            if ((k1[0] & 0x80) != 0)
                k2[blockSize - 1] ^= rb;

            if (message.Length == 0)
            {
                // special case: 1 block of padding only
                byte[] mLast = new byte[blockSize];
                mLast[0] = 0x80;
                for (int i = 0; i < blockSize; i++)
                    mLast[i] ^= k2[i];

                byte[] x = new byte[blockSize]; // zeros
                byte[] y = new byte[blockSize];
                for (int i = 0; i < blockSize; i++)
                    y[i] = (byte)(x[i] ^ mLast[i]);

                return AesEcbEncryptBlock(key, y);
            }

            int n = (message.Length + blockSize - 1) / blockSize;
            bool lastComplete = (message.Length % blockSize) == 0;

            int lastBlockStart = (n - 1) * blockSize;
            byte[] mLast2 = new byte[blockSize];

            if (lastComplete)
            {
                Array.Copy(message, lastBlockStart, mLast2, 0, blockSize);
                for (int i = 0; i < blockSize; i++)
                    mLast2[i] ^= k1[i];
            }
            else
            {
                int lastLen = message.Length - lastBlockStart;
                Array.Copy(message, lastBlockStart, mLast2, 0, lastLen);
                mLast2[lastLen] = 0x80;
                for (int i = 0; i < blockSize; i++)
                    mLast2[i] ^= k2[i];
            }

            byte[] xBuf = new byte[blockSize]; // zeros

            // process all but last block
            if (n > 1)
            {
                for (int blk = 0; blk < n - 1; blk++)
                {
                    byte[] block = new byte[blockSize];
                    Array.Copy(message, blk * blockSize, block, 0, blockSize);

                    byte[] tmp = new byte[blockSize];
                    for (int i = 0; i < blockSize; i++)
                        tmp[i] = (byte)(xBuf[i] ^ block[i]);

                    xBuf = AesEcbEncryptBlock(key, tmp);
                }
            }

            byte[] yBuf = new byte[blockSize];
            for (int i = 0; i < blockSize; i++)
                yBuf[i] = (byte)(xBuf[i] ^ mLast2[i]);

            return AesEcbEncryptBlock(key, yBuf);
        }

        // ---- Small helpers --------------------------------------------------

        private static bool BytesEqual(byte[] a, byte[] b)
        {
            if (a.Length != b.Length) return false;
            for (int i = 0; i < a.Length; i++)
                if (a[i] != b[i]) return false;
            return true;
        }

        private static byte[] Slice(byte[] source, int offset, int length)
        {
            byte[] dst = new byte[length];
            Array.Copy(source, offset, dst, 0, length);
            return dst;
        }
    }
}
