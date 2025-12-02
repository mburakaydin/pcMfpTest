using System;
using System.Collections.Generic;
using System.Text;
using PCSC;
using PCSC.Utils;

namespace pcMfpTest
{
    public class PcscMifarePlusChannel : IMifarePlusChannel, IDisposable
    {
        private readonly ISCardContext _context;
        private readonly SCardReader _reader;
        private readonly string _readerName;
        public Action<string>? Logger { get; set; }

        public PcscMifarePlusChannel(string readerName)
        {
            _readerName = readerName;

            _context = ContextFactory.Instance.Establish(SCardScope.System);
            _reader = new SCardReader(_context);

            var rc = _reader.Connect(_readerName, SCardShareMode.Shared, SCardProtocol.Any);
            if (rc != SCardError.Success)
                throw new Exception($"Connect failed: {SCardHelper.StringifyError(rc)}");
        }

        public byte[] Transceive(byte[] nativeCmd)
        {
            if (nativeCmd == null || nativeCmd.Length == 0)
                throw new ArgumentException("nativeCmd empty", nameof(nativeCmd));

            // nativeCmd[0] = Cmd, nativeCmd[1..] = parameters
            byte cmd = nativeCmd[0];
            int paramLen = nativeCmd.Length - 1;

            // Build ISO 7816-4 wrapped APDU: 90 | Cmd | 00 | 00 | Lc | params | Le
            int apduLen = 4 + 1 + paramLen + 1;
            var apdu = new byte[apduLen];

            apdu[0] = 0x90;                 // CLA
            apdu[1] = cmd;                  // INS = native command
            apdu[2] = 0x00;                 // P1
            apdu[3] = 0x00;                 // P2
            apdu[4] = (byte)paramLen;       // Lc = number of parameter bytes

            if (paramLen > 0)
            {
                Array.Copy(nativeCmd, 1, apdu, 5, paramLen); // CmdData
            }

            apdu[apduLen - 1] = 0x00;       // Le = 0x00 (any length)

            Logger?.Invoke($"NATIVE OUT: {ToHex(nativeCmd)}");
            Logger?.Invoke($"APDU   OUT: {ToHex(apdu)}");

            var sendPci = SCardPCI.GetPci(_reader.ActiveProtocol);
            var recvBuffer = new byte[512];

            var rc = _reader.Transmit(sendPci, apdu, ref recvBuffer);
            if (rc != SCardError.Success)
                throw new Exception($"Transmit failed: {SCardHelper.StringifyError(rc)}");

            // Trim trailing zeros
            int last = Array.FindLastIndex(recvBuffer, b => b != 0);
            if (last < 0)
            {
                Logger?.Invoke("APDU   IN : (empty)");
                return Array.Empty<byte>();
            }

            var fullResp = new byte[last + 1];
            Array.Copy(recvBuffer, fullResp, fullResp.Length);

            Logger?.Invoke($"APDU   IN : {ToHex(fullResp)}");

            if (fullResp.Length < 2)
            {
                Logger?.Invoke("APDU too short for SW1/SW2");
                return Array.Empty<byte>();
            }

            // Last 2 bytes are SW1/SW2
            byte sw1 = fullResp[^2];
            byte sw2 = fullResp[^1];
            //Logger?.Invoke($"SW1SW2    : {sw1:X2}{sw2:X2}");

            //Logger?.Invoke($"fullresponse: {fullResp:X2}");

            // Everything before SW1/SW2 is "native response"
            int dataLen = fullResp.Length - 2; // bytes before SW1
            var nativeResp = new byte[dataLen + 1];
            nativeResp[0] = sw2;               // native status

            if (dataLen > 0)
                Array.Copy(fullResp, 0, nativeResp, 1, dataLen);

            //Logger?.Invoke($"NATIVE IN : {ToHex(nativeResp)}");
            return nativeResp;
        }

        private string ToHex(byte[] data)
        {
            return BitConverter.ToString(data).Replace("-", " ");
        }


        public void Dispose()
        {
            _reader?.Dispose();
            _context?.Dispose();
        }
    }

}
