namespace pcMfpTest
{
    partial class MifarePlusTestForm
    {
        /// <summary>
        ///  Required designer variable.
        /// </summary>
        private System.ComponentModel.IContainer components = null;

        /// <summary>
        ///  Clean up any resources being used.
        /// </summary>
        /// <param name="disposing">true if managed resources should be disposed; otherwise, false.</param>
        protected override void Dispose(bool disposing)
        {
            if (disposing && (components != null))
            {
                components.Dispose();
            }
            base.Dispose(disposing);
        }

        #region Windows Form Designer generated code

        /// <summary>
        ///  Required method for Designer support - do not modify
        ///  the contents of this method with the code editor.
        /// </summary>
        private void InitializeComponent()
        {
            txtLog = new TextBox();
            button1 = new Button();
            cmbReaders = new ComboBox();
            SuspendLayout();
            // 
            // textBox1
            // 
            txtLog.Location = new Point(0, 82);
            txtLog.Multiline = true;
            txtLog.Name = "textBox1";
            txtLog.ScrollBars = ScrollBars.Both;
            txtLog.Size = new Size(800, 256);
            txtLog.TabIndex = 0;
            // 
            // button1
            // 
            button1.Location = new Point(667, 390);
            button1.Name = "button1";
            button1.Size = new Size(112, 34);
            button1.TabIndex = 1;
            button1.Text = "ReadMFP";
            button1.UseVisualStyleBackColor = true;
            button1.Click += btnRead_Click;
            // 
            // comboBox1
            // 
            cmbReaders.FormattingEnabled = true;
            cmbReaders.Location = new Point(12, 26);
            cmbReaders.Name = "comboBox1";
            cmbReaders.Size = new Size(374, 33);
            cmbReaders.TabIndex = 2;
            cmbReaders.SelectedIndexChanged += cmbReaders_SelectedIndexChanged;
            // 
            // Form1
            // 
            AutoScaleDimensions = new SizeF(10F, 25F);
            AutoScaleMode = AutoScaleMode.Font;
            ClientSize = new Size(800, 450);
            Controls.Add(cmbReaders);
            Controls.Add(button1);
            Controls.Add(txtLog);
            Name = "Form1";
            Text = "MfpTest";
            Load += MifarePlusTestForm_Load;
            ResumeLayout(false);
            PerformLayout();
        }

        #endregion

        private TextBox txtLog;
        private Button button1;
        private ComboBox cmbReaders;
    }
}
