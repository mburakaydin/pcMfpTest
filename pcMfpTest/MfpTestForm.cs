using PCSC;
using System.Text;

namespace pcMfpTest
{
    public partial class MifarePlusTestForm : Form
    {
        private ISCardContext _context;
        public MifarePlusTestForm()
        {
            InitializeComponent();

            _context = ContextFactory.Instance.Establish(SCardScope.System);

            LoadReadersIntoCombo();
        }

        private void MifarePlusTestForm_Load(object sender, EventArgs e)
        {

        }

        private void btnRead_Click(object sender, EventArgs e)
        {
            txtLog.Clear();

            try
            {
                if (cmbReaders.SelectedItem == null || cmbReaders.SelectedItem.ToString() == "(no readers)")
                {
                    MessageBox.Show("No reader selected.");
                    return;
                }

                string readerName = cmbReaders.SelectedItem.ToString()!;
                txtLog.AppendText($"Using reader: {readerName}{Environment.NewLine}");

                // 2. Open PC/SC channel (use your channel class name here)
                using var channel = new PcscMifarePlusChannel(readerName)
                {
                    Logger = msg =>
                    {
                        txtLog.AppendText(msg + Environment.NewLine);
                    }
                };

                // 3. Create controller
                var ctrl = new MifarePlusController(channel);

                // TODO: put your real SL3 AES key & key number here
                byte[] key = new byte[16]
                {
            0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
            0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
                };
                int keyNumber = 0x4000;  // or 0x4000 / whatever you use on Android

                txtLog.AppendText("Authenticating (FirstAuth)...\r\n");
                var session = ctrl.FirstAuth(key, keyNumber);
                txtLog.AppendText("FirstAuth OK\r\n");
                txtLog.AppendText($"TI:  {ToHex(session.Ti)}\r\n");
                txtLog.AppendText($"Kenc:{ToHex(session.KeyEnc)}\r\n");
                txtLog.AppendText($"Kmac:{ToHex(session.KeyMac)}\r\n\r\n");

                // 4. Read some blocks (e.g. 4 blocks starting from block 0)
                for (int startBlock = 4; startBlock < 20; startBlock += 4)
                {
                    int blockCount = 4;

                    txtLog.AppendText($"\r\nReading blocks {startBlock} to {startBlock + blockCount - 1}...\r\n");

                    byte[] data = ctrl.ReadBlocks(startBlock, blockCount);

                    txtLog.AppendText("ReadData:" + ToHex(data) + "\r\n");
                }


            }
            catch (Exception ex)
            {
                txtLog.AppendText($"\r\nERROR: {ex.Message}\r\n");
            }
        }

        private static string ToHex(byte[] data)
        {
            if (data == null || data.Length == 0)
                return "(no data)";

            var sb = new StringBuilder(data.Length * 3);
            foreach (var b in data)
                sb.AppendFormat("{0:X2} ", b);

            return sb.ToString();
        }

        private void cmbReaders_SelectedIndexChanged(object sender, EventArgs e)
        {

        }

        private void LoadReadersIntoCombo()
        {
           cmbReaders.Items.Clear();

            var readers = _context.GetReaders();
            if (readers == null || readers.Length == 0)
            {
                cmbReaders.Items.Add("(no readers)");
                cmbReaders.SelectedIndex = 0;
                return;
            }

            foreach (var r in readers)
            {
                cmbReaders.Items.Add(r);
            }

            cmbReaders.SelectedIndex = 0; // select first by default
        }

    }
}
