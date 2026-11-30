"""
Тесты для функций II этапа модуля utils.py (Архитектор системы).

Запуск:  python -m unittest -v test_utils
Тесты кроссплатформенные: на Windows проверяются реальные атрибуты,
вне Windows — логика путей и структура дерева на временных каталогах.
"""

import os
import tempfile
import unittest
from unittest import mock

import utils


def _long_path(prefix: str, parts: int = 40) -> str:
    """Собирает путь длиннее MAX_PATH из повторяющихся сегментов 'folder'."""
    return prefix + "\\" + "\\".join(["folder"] * parts) + "\\file.txt"


class ValidateWindowsPathRecursiveTests(unittest.TestCase):

    def test_valid_path_has_no_problems(self):
        with mock.patch.object(utils.os.path, "exists", return_value=True):
            valid, problems = utils.validate_windows_path_recursive(
                r"C:\Users\Admin\Documents")

        self.assertTrue(valid)
        self.assertEqual(problems, [])

    def test_forbidden_character_reported_once_on_its_level(self):
        with mock.patch.object(utils.os.path, "exists", return_value=True):
            valid, problems = utils.validate_windows_path_recursive(
                r"C:\Users\Ad|min\file.txt")

        self.assertFalse(valid)
        self.assertEqual(len(problems), 1)
        self.assertIn(r"C:\Users\Ad|min", problems[0])
        self.assertIn("'|'", problems[0])
        self.assertIn("Ad|min", problems[0])

    def test_forward_slash_is_reported(self):
        with mock.patch.object(utils.os.path, "exists", return_value=True):
            valid, problems = utils.validate_windows_path_recursive(
                "C:/Users/Admin")

        self.assertFalse(valid)
        self.assertEqual(len(problems), 1)
        self.assertIn("/", problems[0])

    def test_reserved_device_name_is_reported(self):
        with mock.patch.object(utils.os.path, "exists", return_value=True):
            valid, problems = utils.validate_windows_path_recursive(
                r"C:\Logs\nul.txt")

        self.assertFalse(valid)
        self.assertTrue(any("NUL" in problem.upper() for problem in problems))

    def test_missing_levels_listed_up_to_existing_parent(self):
        existing = {"C:\\", r"C:\Users", r"C:\Users\Admin"}

        with mock.patch.object(utils.os.path, "exists",
                               lambda p: p in existing):
            valid, problems = utils.validate_windows_path_recursive(
                r"C:\Users\Admin\Missing\file.txt")

        self.assertFalse(valid)
        self.assertEqual(problems, [
            r"C:\Users\Admin\Missing\file.txt: путь не найден",
            r"C:\Users\Admin\Missing: путь не найден",
        ])

    def test_too_long_levels_are_all_reported(self):
        long_path = _long_path(r"C:\Users\Admin")
        self.assertGreater(len(long_path), utils.WINDOWS_MAX_PATH)

        # Ожидаемое число уровней: каждый уровень, длина которого > MAX_PATH
        expected_levels = 0
        level = long_path
        while level:
            if len(level) > utils.WINDOWS_MAX_PATH:
                expected_levels += 1
            level = utils._windows_parent(level)

        with mock.patch.object(utils.os.path, "exists", return_value=True):
            valid, problems = utils.validate_windows_path_recursive(long_path)

        self.assertFalse(valid)
        self.assertEqual(len(problems), expected_levels)
        self.assertTrue(problems[0].startswith(long_path))
        self.assertTrue(all("превышает максимум" in p for p in problems))

    def test_extended_prefix_allows_long_paths(self):
        long_path = "\\\\?\\" + _long_path(r"C:\Users\Admin")

        with mock.patch.object(utils.os.path, "exists", return_value=True):
            valid, problems = utils.validate_windows_path_recursive(long_path)

        self.assertTrue(valid, problems)

    def test_invalid_drive_letter_is_reported(self):
        with mock.patch.object(utils.os.path, "exists", return_value=True):
            valid, problems = utils.validate_windows_path_recursive(
                r"1:\folder\file.txt")

        self.assertFalse(valid)
        self.assertTrue(any("диска" in problem for problem in problems))

    def test_depth_guard_stops_recursion(self):
        valid, problems = utils.validate_windows_path_recursive(
            r"C:\Users",
            depth=utils.WINDOWS_MAX_RECURSION_DEPTH + 1)

        self.assertFalse(valid)
        self.assertIn("глубина", problems[0])

    def test_bad_type_and_empty_path(self):
        self.assertEqual(utils.validate_windows_path_recursive(None),
                         (False, ["некорректный тип пути"]))
        self.assertEqual(utils.validate_windows_path_recursive("   "),
                         (False, ["пустой путь"]))

    def test_path_object_is_accepted(self):
        from pathlib import Path

        with mock.patch.object(utils.os.path, "exists", return_value=True):
            result = utils.validate_windows_path_recursive(
                Path("folder") / "file.txt")

        # Path принимается без TypeError; результат — (bool, list)
        self.assertIsInstance(result, tuple)
        self.assertIsInstance(result[0], bool)
        self.assertIsInstance(result[1], list)


class ResolveLongPathsRecursiveTests(unittest.TestCase):

    def test_short_path_is_unchanged(self):
        self.assertEqual(
            utils.resolve_long_paths_recursive(r"C:\Users\Admin"),
            r"C:\Users\Admin")

    def test_short_path_with_other_separators_is_unchanged(self):
        # Короткий путь возвращается дословно, без нормализации разделителей
        for short in ("C:/Users/Admin", "C:\\Users\\Admin\\",
                      "/tmp/dir/file.txt"):
            self.assertEqual(utils.resolve_long_paths_recursive(short), short)

    def test_drive_root_is_unchanged(self):
        self.assertEqual(utils.resolve_long_paths_recursive("C:\\"), "C:\\")

    def test_long_drive_path_gets_prefix(self):
        long_path = _long_path(r"C:\Users\Admin")

        self.assertEqual(
            utils.resolve_long_paths_recursive(long_path),
            "\\\\?\\" + long_path)

    def test_long_unc_path_gets_unc_prefix(self):
        long_path = _long_path(r"\\server\share")

        self.assertEqual(
            utils.resolve_long_paths_recursive(long_path),
            "\\\\?\\UNC\\" + long_path[2:])

    def test_already_prefixed_paths_are_unchanged(self):
        for path in (r"\\?\C:\very\long\path", r"\\.\PhysicalDrive0",
                     r"\\?\UNC\server\share\x"):
            self.assertEqual(utils.resolve_long_paths_recursive(path), path)

    def test_short_parent_of_long_path_stays_without_prefix(self):
        # Родитель короткого пути не должен получать префикс
        # (рекурсия идёт от корня, а не наоборот).
        self.assertEqual(
            utils.resolve_long_paths_recursive(r"C:\folder\file.txt"),
            r"C:\folder\file.txt")

    def test_relative_long_path_is_not_prefixed(self):
        relative = "\\".join(["dir"] * 70) + "\\file.txt"
        self.assertGreater(len(relative), utils.WINDOWS_MAX_PATH)

        self.assertEqual(
            utils.resolve_long_paths_recursive(relative), relative)

    def test_custom_prefix(self):
        long_path = _long_path(r"C:\Users")

        self.assertEqual(
            utils.resolve_long_paths_recursive(long_path, prefix="\\\\.\\"),
            "\\\\.\\" + long_path)

    def test_forward_slashes_become_backslashes_in_extended_path(self):
        long_path = "C:/" + "/".join(["folder"] * 40) + "/file.txt"

        self.assertEqual(
            utils.resolve_long_paths_recursive(long_path),
            "\\\\?\\" + long_path.replace("/", "\\"))

    def test_trailing_separator_is_handled(self):
        long_path = _long_path(r"C:\Users\Admin") + "\\"

        self.assertEqual(
            utils.resolve_long_paths_recursive(long_path),
            "\\\\?\\" + long_path[:-1])

    def test_bad_type_raises(self):
        with self.assertRaises(TypeError):
            utils.resolve_long_paths_recursive(123)


class CollectMetadataTests(unittest.TestCase):

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

        os.makedirs(os.path.join(self.root, "a", "b"))
        os.makedirs(os.path.join(self.root, "a", "empty"))
        self._write(os.path.join(self.root, "a", "b", "c.txt"), b"12345")
        self._write(os.path.join(self.root, "a", "d.txt"), b"1234567890")
        self._write(os.path.join(self.root, "e.bin"), b"1")
        self._write(os.path.join(self.root, ".hidden"), b"")

    def tearDown(self):
        self._tmp.cleanup()

    @staticmethod
    def _write(path, data):
        with open(path, "wb") as handle:
            handle.write(data)

    def _child(self, node, name):
        return next(c for c in node["children"] if c["name"] == name)

    def test_tree_structure_and_totals(self):
        metadata = utils.collect_windows_metadata_recursive(self.root,
                                                            max_depth=10)
        summary = metadata["summary"]

        self.assertEqual(metadata["type"], "directory")
        self.assertEqual(metadata["depth"], 0)
        self.assertEqual({c["name"] for c in metadata["children"]},
                         {"a", "e.bin", ".hidden"})
        # Сначала каталоги, потом файлы
        self.assertEqual(metadata["children"][0]["name"], "a")

        self.assertEqual(summary["files"], 4)
        self.assertEqual(summary["directories"], 3)
        self.assertEqual(summary["total_size"], 5 + 10 + 1)
        self.assertEqual(summary["max_depth_reached"], 3)
        self.assertFalse(summary["truncated"])
        self.assertEqual(summary["errors"], [])

        self.assertEqual(summary["files_by_depth"], {1: 2, 2: 1, 3: 1})
        self.assertEqual(summary["extensions_by_depth"][".txt"], {2: 1, 3: 1})
        self.assertEqual(summary["extensions_by_depth"][".bin"], {1: 1})

        a_node = self._child(metadata, "a")
        self.assertEqual(a_node["stats"]["files"], 1)
        self.assertEqual(a_node["stats"]["directories"], 2)
        self.assertEqual(a_node["stats"]["total_size"], 10)
        self.assertEqual(a_node["total"]["files"], 2)
        self.assertEqual(a_node["total"]["directories"], 2)
        self.assertEqual(a_node["total"]["size"], 15)

        c_node = self._child(self._child(a_node, "b"), "c.txt")
        self.assertEqual(c_node["type"], "file")
        self.assertEqual(c_node["size"], 5)
        self.assertEqual(c_node["depth"], 3)
        self.assertEqual(c_node["extension"], ".txt")
        self.assertEqual(c_node["children"], [])

        hidden = self._child(metadata, ".hidden")
        if not utils.is_windows_os():
            self.assertTrue(hidden["attributes"]["hidden"])
            self.assertEqual(summary["attributes"]["hidden"], 1)

    def test_depth_truncation(self):
        metadata = utils.collect_windows_metadata_recursive(self.root,
                                                            max_depth=1)
        summary = metadata["summary"]

        self.assertTrue(summary["truncated"])
        self.assertEqual(summary["max_depth"], 1)
        self.assertEqual(summary["files"], 2)
        self.assertEqual(summary["directories"], 1)

        a_node = self._child(metadata, "a")
        self.assertTrue(a_node["truncated"])
        self.assertEqual(a_node["children"], [])
        self.assertNotIn("stats", a_node)

        e_node = self._child(metadata, "e.bin")
        self.assertFalse(e_node["truncated"])

    def test_max_depth_zero_returns_root_only(self):
        metadata = utils.collect_windows_metadata_recursive(self.root,
                                                            max_depth=0)
        self.assertEqual(metadata["children"], [])
        self.assertTrue(metadata["summary"]["truncated"])
        self.assertEqual(metadata["summary"]["files"], 0)

    def test_empty_directory_is_not_marked_truncated(self):
        empty = os.path.join(self.root, "a", "empty")
        metadata = utils.collect_windows_metadata_recursive(empty, max_depth=0)
        self.assertFalse(metadata["truncated"])
        self.assertEqual(metadata["summary"]["files"], 0)

    def test_missing_path_returns_error_node(self):
        missing = os.path.join(self.root, "nope")
        metadata = utils.collect_windows_metadata_recursive(missing)

        self.assertEqual(metadata["type"], "error")
        self.assertEqual(metadata["summary"]["errors"],
                         ["{0}: путь не найден".format(missing)])

    def test_single_file_root(self):
        target = os.path.join(self.root, "e.bin")
        metadata = utils.collect_windows_metadata_recursive(target)

        self.assertEqual(metadata["type"], "file")
        self.assertEqual(metadata["size"], 1)
        self.assertEqual(metadata["summary"]["files_by_depth"], {0: 1})

    def test_symlink_loop_is_not_followed(self):
        link = os.path.join(self.root, "a", "b", "loop")
        try:
            os.symlink(self.root, link)
        except (OSError, NotImplementedError):
            self.skipTest("символические ссылки недоступны")

        metadata = utils.collect_windows_metadata_recursive(self.root,
                                                            max_depth=10)
        loop = self._child(self._child(metadata, "a"), "b")
        loop = self._child(loop, "loop")

        self.assertEqual(loop["type"], "link")
        self.assertEqual(loop["children"], [])

    def test_depth_is_capped(self):
        metadata = utils.collect_windows_metadata_recursive(self.root,
                                                            max_depth=10_000)
        self.assertEqual(metadata["summary"]["max_depth"],
                         utils.WINDOWS_MAX_RECURSION_DEPTH)

    def test_bad_input(self):
        with self.assertRaises(TypeError):
            utils.collect_windows_metadata_recursive(None)
        with self.assertRaises(ValueError):
            utils.collect_windows_metadata_recursive("   ")

    def test_report_contains_summary_and_tree(self):
        metadata = utils.collect_windows_metadata_recursive(self.root,
                                                            max_depth=10)
        report = utils.format_metadata_report(metadata)

        self.assertIn("Файлов: 4", report)
        self.assertIn("Каталогов: 3", report)
        self.assertIn("Дерево", report)
        self.assertIn("e.bin", report)
        self.assertIn("[DIR]", report)
        self.assertIn("c.txt", report)

    def test_report_limits_tree_lines(self):
        metadata = utils.collect_windows_metadata_recursive(self.root,
                                                            max_depth=10)
        report = utils.format_metadata_report(metadata, max_tree_lines=3)

        self.assertIn("ограничен 3 строками", report)
        self.assertNotIn("c.txt", report)


class StageOneHelpersTests(unittest.TestCase):

    def test_hidden_fallback_outside_windows(self):
        if utils.is_windows_os():
            self.skipTest("проверка эмуляции вне Windows")

        self.assertTrue(utils.is_hidden_windows_file("/tmp/.bashrc"))
        self.assertFalse(utils.is_hidden_windows_file("/tmp/bashrc"))

    def test_attributes_of_missing_file_are_zero(self):
        self.assertEqual(utils.get_windows_attributes(
            os.path.join(tempfile.gettempdir(), "no_such_file_42")), 0)


if __name__ == "__main__":
    unittest.main()
