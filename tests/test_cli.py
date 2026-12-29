import os
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class CliSmokeTests(unittest.TestCase):
    def run_cli(self, script, *arguments):
        env = os.environ.copy()
        env['PYTHONIOENCODING'] = 'utf-8'
        env['PYTHONDONTWRITEBYTECODE'] = '1'
        return subprocess.run(
            [sys.executable, '-B', str(ROOT / script), *arguments],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            encoding='utf-8',
            errors='replace',
            timeout=60,
        )

    def test_cli_help(self):
        for script in ('packer_detector.py', 'ml_packer_detector.py'):
            with self.subTest(script=script):
                completed = self.run_cli(script, '--help')
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertIn('usage:', completed.stdout)

    def test_non_pe_file_fails_cleanly(self):
        completed = self.run_cli('packer_detector.py', 'README.md')
        self.assertEqual(completed.returncode, 1)
        self.assertNotIn('Traceback', completed.stdout + completed.stderr)
        self.assertIn('无法加载 PE 文件', completed.stderr)

    def test_batch_continues_after_parse_errors(self):
        completed = self.run_cli('packer_detector.py', '-b', 'README.md', 'LICENSE')
        self.assertEqual(completed.returncode, 1)
        self.assertNotIn('Traceback', completed.stdout + completed.stderr)
        self.assertIn('批量检测统计', completed.stdout)
        self.assertIn('解析失败: 2', completed.stdout)

    def test_wildcard_argument_is_expanded(self):
        completed = self.run_cli('packer_detector.py', 'README.m*')
        self.assertEqual(completed.returncode, 1)
        self.assertNotIn('未找到文件', completed.stderr)
        self.assertIn('无法加载 PE 文件', completed.stderr)


if __name__ == '__main__':
    unittest.main()
