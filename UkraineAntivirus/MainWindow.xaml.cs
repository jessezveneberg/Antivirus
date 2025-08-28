using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.IO.Compression;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Diagnostics;
using System.Timers;
using System.Threading.Tasks;

namespace UkraineAntivirusPro
{
    public partial class MainWindow : Window
    {
        private Dictionary<string, string> virusSignatures = new Dictionary<string, string>();
        private List<string> infectedFiles = new List<string>();
        private FileSystemWatcher fileWatcher;
        private bool isRealTimeActive = true;
        private DateTime lastUpdateTime = DateTime.Now;
        private PerformanceCounter cpuCounter;
        private PerformanceCounter ramCounter;
        private Timer resourceTimer;

        public MainWindow()
        {
            InitializeComponent();
            LoadVirusSignatures();
            InitializeRealTimeProtection();
            InitializeResourceMonitoring();
            UpdateStatus();
        }

        private void InitializeResourceMonitoring()
        {
            try
            {
                cpuCounter = new PerformanceCounter("Processor", "% Processor Time", "_Total");
                ramCounter = new PerformanceCounter("Memory", "% Committed Bytes In Use");

                resourceTimer = new Timer(1000);
                resourceTimer.Elapsed += (s, e) => UpdateResourceUsage();
                resourceTimer.AutoReset = true;
                resourceTimer.Start();
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Помилка ініціалізації моніторингу ресурсів: {ex.Message}", "Помилка", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void UpdateResourceUsage()
        {
            try
            {
                float cpuUsage = cpuCounter.NextValue();
                float ramUsage = ramCounter.NextValue();

                Dispatcher.Invoke(() =>
                {
                    CpuProgressBar.Value = cpuUsage;
                    CpuUsageText.Text = $"{cpuUsage:F1}%";
                    RamProgressBar.Value = ramUsage;
                    RamUsageText.Text = $"{ramUsage:F1}%";
                });
            }
            catch (Exception ex)
            {
                Dispatcher.Invoke(() =>
                {
                    ResultsTextBox.Text += $"Помилка оновлення ресурсів: {ex.Message}\n";
                });
            }
        }

        private void LoadVirusSignatures()
        {
            try
            {
                string sigPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "signatures.dat");
                if (File.Exists(sigPath))
                {
                    var lines = File.ReadAllLines(sigPath);
                    foreach (var line in lines)
                    {
                        var parts = line.Split('|');
                        if (parts.Length == 2)
                        {
                            virusSignatures[parts[0]] = parts[1];
                        }
                    }
                }
                else
                {
                    virusSignatures.Add("EICAR-TEST-FILE", "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
                    virusSignatures.Add("TEST-VIRUS-1", "UKRAINE-ANTIVIRUS-TEST-MALWARE-1");
                    virusSignatures.Add("TEST-VIRUS-2", "UKRAINE-ANTIVIRUS-TEST-MALWARE-2");
                }
                LastUpdateText.Text = $"Оновлено: {lastUpdateTime:dd.MM.yyyy HH:mm}";
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Помилка завантаження сигнатур: {ex.Message}", "Помилка", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void InitializeRealTimeProtection()
        {
            fileWatcher = new FileSystemWatcher();
            fileWatcher.Path = "C:\\";
            fileWatcher.IncludeSubdirectories = true;
            fileWatcher.NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite;
            fileWatcher.Created += FileWatcher_Created;
            fileWatcher.Changed += FileWatcher_Changed;
            fileWatcher.Renamed += FileWatcher_Renamed;
            fileWatcher.EnableRaisingEvents = isRealTimeActive;
        }

        private void FileWatcher_Created(object sender, FileSystemEventArgs e)
        {
            Dispatcher.Invoke(() => CheckFileInRealTime(e.FullPath, "створений"));
        }

        private void FileWatcher_Changed(object sender, FileSystemEventArgs e)
        {
            Dispatcher.Invoke(() => CheckFileInRealTime(e.FullPath, "змінений"));
        }

        private void FileWatcher_Renamed(object sender, RenamedEventArgs e)
        {
            Dispatcher.Invoke(() => CheckFileInRealTime(e.FullPath, "перейменований"));
        }

        private void CheckFileInRealTime(string filePath, string action)
        {
            if (IsFileInfected(filePath))
            {
                infectedFiles.Add(filePath);
                Dispatcher.Invoke(() =>
                {
                    ResultsTextBox.Text += $"[РЕАЛЬНИЙ ЧАС] {DateTime.Now:HH:mm:ss} - Виявлено загрозу у {action} файлі: {filePath}\n";
                    QuarantineFile(filePath);
                });
            }
        }

        private async void ScanButton_Click(object sender, RoutedEventArgs e)
        {
            string directoryPath = DirectoryTextBox.Text;

            if (!Directory.Exists(directoryPath))
            {
                MessageBox.Show("Вказана папка не існує!", "Помилка", MessageBoxButton.OK, MessageBoxImage.Error);
                return;
            }

            infectedFiles.Clear();
            ResultsTextBox.Text = $"=== Початок сканування {DateTime.Now:dd.MM.yyyy HH:mm:ss} ===\n";
            ScanProgressBar.Value = 0;
            ScanProgressBar.Visibility = Visibility.Visible;
            ProgressTextBlock.Text = "0%";
            ScanButton.IsEnabled = false;

            try
            {
                bool deepScan = ((ComboBoxItem)ScanTypeComboBox.SelectedItem).Content.ToString().Contains("Повне");
                bool scanArchives = ((ComboBoxItem)ScanTypeComboBox.SelectedItem).Content.ToString().Contains("архівів");

                await Task.Run(() => ScanDirectory(directoryPath, deepScan, scanArchives));

                ResultsTextBox.Text += $"\n=== Сканування завершено {DateTime.Now:HH:mm:ss} ===\n";
                ResultsTextBox.Text += $"Перевірено файлів: {ScanProgressBar.Maximum}\n";
                ResultsTextBox.Text += $"Знайдено загроз: {infectedFiles.Count}\n";

                if (infectedFiles.Count > 0)
                {
                    ResultsTextBox.Text += "\nСписок інфікованих файлів:\n";
                    foreach (var file in infectedFiles)
                    {
                        ResultsTextBox.Text += $"- {file}\n";
                    }
                    MessageBox.Show($"Знайдено {infectedFiles.Count} загроз!", "Результат сканування", MessageBoxButton.OK, MessageBoxImage.Warning);
                }
                else
                {
                    ResultsTextBox.Text += "\nЗагроз не знайдено. Ваша система чиста!\n";
                    MessageBox.Show("Загроз не знайдено!", "Результат сканування", MessageBoxButton.OK, MessageBoxImage.Information);
                }
            }
            catch (Exception ex)
            {
                ResultsTextBox.Text += $"\nПомилка: {ex.Message}\n";
            }
            finally
            {
                ScanButton.IsEnabled = true;
                ProgressTextBlock.Text = "";
                UpdateStatus();
            }
        }

        private void ScanDirectory(string directoryPath, bool deepScan, bool scanArchives)
        {
            try
            {
                var files = Directory.GetFiles(directoryPath).ToList();
                var directories = Directory.GetDirectories(directoryPath);

                if (deepScan)
                {
                    files = files.Concat(GetFilesFromArchives(directoryPath, scanArchives)).ToList();
                }

                Dispatcher.Invoke(() => ScanProgressBar.Maximum = files.Count);

                for (int i = 0; i < files.Count; i++)
                {
                    string file = files[i];
                    int progress = (int)((i + 1) / (double)files.Count * 100);

                    Dispatcher.Invoke(() =>
                    {
                        ScanProgressBar.Value = i + 1;
                        ProgressTextBlock.Text = $"{progress}%";
                        StatsTextBlock.Text = $"Сканування: {file}";
                    });

                    if (IsFileInfected(file))
                    {
                        infectedFiles.Add(file);
                        Dispatcher.Invoke(() =>
                        {
                            ResultsTextBox.Text += $"!!! ВИЯВЛЕНО ЗАГРОЗУ: {file}\n";
                        });
                    }
                }

                foreach (string directory in directories)
                {
                    ScanDirectory(directory, deepScan, scanArchives);
                }
            }
            catch (UnauthorizedAccessException)
            {
                Dispatcher.Invoke(() =>
                {
                    ResultsTextBox.Text += $"Немає доступу до папки: {directoryPath}\n";
                });
            }
        }

        private IEnumerable<string> GetFilesFromArchives(string directoryPath, bool scanArchives)
        {
            if (!scanArchives) yield break;

            var archives = Directory.GetFiles(directoryPath, "*.zip");

            foreach (var archive in archives)
            {
                List<string> entries = new List<string>();

                try
                {
                    using (var zip = ZipFile.OpenRead(archive))
                    {
                        foreach (var entry in zip.Entries)
                        {
                            if (!entry.FullName.EndsWith("/"))
                            {
                                entries.Add($"{archive}|{entry.FullName}");
                            }
                        }
                    }
                }
                catch
                {
                    // Ігнорувати пошкоджені архіви
                }

                foreach (var entry in entries)
                {
                    yield return entry;
                }
            }
        }

        private bool IsFileInfected(string filePath)
        {
            try
            {
                // Ігнорування власних файлів програми
                if (filePath.Contains("UkraineAntivirusPro") || filePath.Contains("MainWindow"))
                {
                    Dispatcher.Invoke(() => ResultsTextBox.Text += $"[Ігнор] Пропущено {filePath} (власний файл програми)\n");
                    return false;
                }

                string content;
                if (filePath.Contains("|")) // Файл у ZIP-архіві
                {
                    var parts = filePath.Split('|');
                    using (var zip = ZipFile.OpenRead(parts[0]))
                    {
                        var entry = zip.GetEntry(parts[1]);
                        if (entry == null) return false;
                        using (var stream = entry.Open())
                        using (var reader = new StreamReader(stream))
                        {
                            content = reader.ReadToEnd();
                            Dispatcher.Invoke(() => ResultsTextBox.Text += $"[DEBUG] Зчитано з архіву {parts[1]}: {content.Substring(0, Math.Min(50, content.Length))}\n");
                        }
                    }
                }
                else // Звичайний файл
                {
                    content = File.ReadAllText(filePath);
                    Dispatcher.Invoke(() => ResultsTextBox.Text += $"[DEBUG] Зчитано файл {filePath}: {content.Substring(0, Math.Min(50, content.Length))}\n");
                }

                // Перевірка сигнатур із нечутливістю до регістру
                foreach (var signature in virusSignatures.Values)
                {
                    if (content.Contains(signature) || content.ToLower().Contains(signature.ToLower()))
                    {
                        Dispatcher.Invoke(() => ResultsTextBox.Text += $"[DEBUG] Виявлено сигнатуру: {signature} у {filePath}\n");
                        return true;
                    }
                }

                // Додатковий тест на EICAR
                string eicarTest = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
                if (content.Contains(eicarTest) || content.ToLower().Contains(eicarTest.ToLower()))
                {
                    Dispatcher.Invoke(() => ResultsTextBox.Text += $"[DEBUG] Виявлено EICAR-тест у {filePath}\n");
                    return true;
                }

                return false;
            }
            catch (Exception ex)
            {
                Dispatcher.Invoke(() => ResultsTextBox.Text += $"[Помилка] Не вдалося перевірити {filePath}: {ex.Message}\n");
                return false;
            }
        }
        private async void UpdateButton_Click(object sender, RoutedEventArgs e)
        {
            UpdateButton.IsEnabled = false;
            ResultsTextBox.Text += "\n=== Оновлення вірусних баз ===\n";

            try
            {
                string updateUrl = "https://example.com/antivirus/signatures.dat";
                string tempFile = Path.GetTempFileName();

                using (var client = new WebClient())
                {
                    client.DownloadProgressChanged += (s, args) =>
                    {
                        Dispatcher.Invoke(() =>
                        {
                            ScanProgressBar.Value = args.ProgressPercentage;
                            ProgressTextBlock.Text = $"{args.ProgressPercentage}%";
                            StatsTextBlock.Text = $"Завантаження: {args.BytesReceived / 1024}KB/{args.TotalBytesToReceive / 1024}KB";
                        });
                    };

                    await client.DownloadFileTaskAsync(new Uri(updateUrl), tempFile);
                }

                var newSignatures = File.ReadAllLines(tempFile);
                if (newSignatures.Length > virusSignatures.Count)
                {
                    File.Copy(tempFile, Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "signatures.dat"), true);
                    virusSignatures.Clear();
                    foreach (var line in newSignatures)
                    {
                        var parts = line.Split('|');
                        if (parts.Length == 2) virusSignatures[parts[0]] = parts[1];
                    }
                    lastUpdateTime = DateTime.Now;
                    LastUpdateText.Text = $"Оновлено: {lastUpdateTime:dd.MM.yyyy HH:mm}";
                    ResultsTextBox.Text += $"Оновлено {virusSignatures.Count} сигнатур!\n";
                    MessageBox.Show("Бази вірусів успішно оновлено!", "Оновлення", MessageBoxButton.OK, MessageBoxImage.Information);
                }
            }
            catch (Exception ex)
            {
                ResultsTextBox.Text += $"Помилка оновлення: {ex.Message}\n";
                MessageBox.Show("Не вдалося оновити бази вірусів", "Помилка", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            finally
            {
                UpdateButton.IsEnabled = true;
                UpdateStatus();
            }
        }

        private void RealTimeButton_Click(object sender, RoutedEventArgs e)
        {
            isRealTimeActive = !isRealTimeActive;
            fileWatcher.EnableRaisingEvents = isRealTimeActive;
            RealTimeButton.Content = isRealTimeActive ? "Вимк. моніторинг" : "Увімк. моніторинг";
            StatusText.Text = isRealTimeActive ? "Захист активний" : "Захист вимкнений";
            StatusText.Foreground = isRealTimeActive ? Brushes.Green : Brushes.Red;
            ResultsTextBox.Text += $"[СИСТЕМА] Моніторинг у реальному часі {(isRealTimeActive ? "увімкнено" : "вимкнено")}\n";
        }

        private void QuarantineButton_Click(object sender, RoutedEventArgs e)
        {
            if (infectedFiles.Count == 0)
            {
                MessageBox.Show("Немає файлів для карантину!", "Інформація", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }

            var result = MessageBox.Show($"Перемістити {infectedFiles.Count} файлів до карантину?", "Підтвердження", MessageBoxButton.YesNo, MessageBoxImage.Question);
            if (result != MessageBoxResult.Yes) return;

            int movedFiles = 0;
            foreach (var file in infectedFiles.ToList())
            {
                if (QuarantineFile(file)) movedFiles++;
            }

            ResultsTextBox.Text += $"\nПереміщено до карантину: {movedFiles} файлів\n";
            MessageBox.Show($"Переміщено {movedFiles} файлів до карантину", "Карантин", MessageBoxButton.OK, MessageBoxImage.Information);
            infectedFiles.Clear();
            UpdateStatus();
        }

        private bool QuarantineFile(string filePath)
        {
            try
            {
                string quarantineDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "UkraineAntivirusPro", "Quarantine");
                Directory.CreateDirectory(quarantineDir);

                string fileName = Path.GetFileName(filePath);
                string destFile = Path.Combine(quarantineDir, fileName);

                int counter = 1;
                while (File.Exists(destFile))
                {
                    string newName = $"{Path.GetFileNameWithoutExtension(fileName)}({counter}){Path.GetExtension(fileName)}";
                    destFile = Path.Combine(quarantineDir, newName);
                    counter++;
                }

                File.Move(filePath, destFile);
                infectedFiles.Remove(filePath);
                return true;
            }
            catch (Exception ex)
            {
                ResultsTextBox.Text += $"Помилка при переміщенні {filePath}: {ex.Message}\n";
                return false;
            }
        }

        private void BrowseButton_Click(object sender, RoutedEventArgs e)
        {
            var dialog = new System.Windows.Forms.FolderBrowserDialog();
            System.Windows.Forms.DialogResult result = dialog.ShowDialog();

            if (result == System.Windows.Forms.DialogResult.OK && !string.IsNullOrWhiteSpace(dialog.SelectedPath))
            {
                DirectoryTextBox.Text = dialog.SelectedPath;
            }
        }

        private void UpdateStatus()
        {
            StatusText.Text = isRealTimeActive ? "Захист активний" : "Захист вимкнений";
            StatusText.Foreground = isRealTimeActive ? Brushes.Green : Brushes.Red;
            StatsTextBlock.Text = infectedFiles.Count > 0 ?
                $"Знайдено {infectedFiles.Count} загроз!" :
                "Система чиста";
        }

        private void Window_Closing(object sender, System.ComponentModel.CancelEventArgs e)
        {
            if (infectedFiles.Count > 0)
            {
                var result = MessageBox.Show("У вас є необроблені інфіковані файли. Вийти без карантину?", "Попередження",
                    MessageBoxButton.YesNo, MessageBoxImage.Warning);
                if (result != MessageBoxResult.Yes) e.Cancel = true;
            }

            resourceTimer?.Stop();
            resourceTimer?.Dispose();
            cpuCounter?.Dispose();
            ramCounter?.Dispose();
        }
    }
}