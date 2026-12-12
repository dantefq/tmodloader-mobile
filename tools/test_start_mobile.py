"""Verify launch and save guards against simulated ADB replies."""
import contextlib
import io
import subprocess
import sys
import unittest
from unittest.mock import patch

import start_mobile

REGISTRATION = (
    'instrumentation:tm.loader.companion/.ModInstrumentation '
    f'(target={start_mobile.PACKAGE})'
)
GAME = ['device', 'package:/base.apk']
COMPANION = [*GAME, 'arm64-v8a', REGISTRATION]
READY = 'Instrumentation registry ready\nOriginal Application.onCreate returned'


class StartMobileTests(unittest.TestCase):
    def run_launcher(self, options, replies, expected, error=None):
        argv = ['start_mobile.py', '--serial', 'test', *options]
        results = [subprocess.CompletedProcess([], 0, stdout, '') for stdout in replies]
        with patch.object(sys, 'argv', argv), \
                patch.object(start_mobile.subprocess, 'run', side_effect=results) as adb, \
                patch.object(start_mobile.time, 'sleep'), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            if error:
                with self.assertRaisesRegex(RuntimeError, error):
                    start_mobile.main()
            else:
                start_mobile.main()
                self.assertIn(expected, output.getvalue())
        self.assertEqual(adb.call_count, len(replies))
        return [call.args[0][3:] for call in adb.call_args_list]

    def test_running_game_needs_confirmation_in_both_modes(self):
        for options, preflight in (([], COMPANION), (['--vanilla'], GAME)):
            with self.subTest(options=options):
                commands = self.run_launcher(options, [*preflight, '123'], None, 'Save and exit')
                self.assertFalse(any(cmd[:2] == ['shell', 'am'] for cmd in commands))

    def test_check_does_not_start_or_stop_game(self):
        for options, replies in ((['--check'], COMPANION), (['--check', '--vanilla'], GAME)):
            with self.subTest(options=options):
                commands = self.run_launcher(options, replies, 'ADB preflight passed')
                self.assertFalse(any(cmd[:2] == ['shell', 'am'] for cmd in commands))

    def test_companion_polls_new_process_only(self):
        replies = [*COMPANION, '123', '', '123', '456', READY, 'Status: ok', '456']
        commands = self.run_launcher(['--saved-and-exited'], replies, 'Android Terraria started')
        self.assertEqual([cmd for cmd in commands if cmd[0] == 'logcat'],
                         [['logcat', '-d', '--pid=456', '-t', '1000']])

    def test_companion_rejects_activity_failure(self):
        replies = [*COMPANION, '', '', '456', READY, 'Status: timeout']
        self.run_launcher([], replies, None, 'did not confirm')

    def test_vanilla_requires_new_process_after_stop(self):
        for pid in ('123', '456'):
            with self.subTest(pid=pid):
                replies = [*GAME, '123', '', 'Status: ok', pid]
                commands = self.run_launcher(
                    ['--vanilla', '--saved-and-exited'], replies, 'started without companion',
                    error='did not start in a new process' if pid == '123' else None,
                )
                self.assertIn(['shell', 'am', 'force-stop', '--user', '0', start_mobile.PACKAGE], commands)
                self.assertFalse(any('instrumentation' in ' '.join(cmd) for cmd in commands))


if __name__ == '__main__':
    unittest.main()
