using System;
using System.Threading;
using System.Windows.Forms;

namespace ClaudeHostAccountManager;

internal static class Program
{
    private const string MutexName = @"Local\ClaudeHostAccountManager_SingleInstance_v1";

    [STAThread]
    private static void Main()
    {
        using var mutex = new Mutex(true, MutexName, out bool createdNew);
        if (!createdNew)
        {
            MessageBox.Show(
                "宿主机 Claude 账号管家已在系统托盘运行中，请点击右下角托盘图标打开。",
                "宿主机 Claude 账号管家",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
            return;
        }

        ApplicationConfiguration.Initialize();
        using var context = new TrayAppContext();
        Application.Run(context);
    }
}
