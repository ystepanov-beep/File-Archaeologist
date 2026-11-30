"""
utils.py — базовые утилиты Windows (модуль Архитектора системы).

Этап I:  is_windows_os, validate_windows_path, format_size, get_parent_path,
         safe_windows_listdir, is_hidden_windows_file.
Этап II: validate_windows_path_recursive, collect_windows_metadata_recursive,
         resolve_long_paths_recursive (+ вспомогательные функции).

Модуль не зависит от остальных модулей команды.
"""

import ctypes
import itertools
import ntpath
import os
import platform
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple, Union

PathString = Union[str, Path]

# =============================================================================
# Константы Windows
# =============================================================================

PROHIBITED_CHARACTERS = frozenset('/:*?"<>|')
"""Символы, запрещённые в именах файлов Windows
(":" допустимо только в букве диска)."""

WINDOWS_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {"COM{0}".format(number) for number in range(1, 10)}
    | {"LPT{0}".format(number) for number in range(1, 10)}
)
"""Зарезервированные имена устройств Windows (CON, NUL, COM1-9, LPT1-9)."""

WINDOWS_MAX_PATH = 260
"""MAX_PATH — предел длины обычного пути Windows."""

WINDOWS_EXTENDED_MAX_PATH = 32767
"""Предел длины пути с префиксом \\\\?\\."""

WINDOWS_MAX_RECURSION_DEPTH = 100
"""Максимальная глубина рекурсии по уровням пути
(защита от бесконечного спуска)."""

FILE_ATTRIBUTE_READONLY = 0x1
FILE_ATTRIBUTE_HIDDEN = 0x2
FILE_ATTRIBUTE_SYSTEM = 0x4
FILE_ATTRIBUTE_DIRECTORY = 0x10
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF

# Типы элементов для метаданных (этап II)
TYPE_DIRECTORY = "directory"
TYPE_FILE = "file"
TYPE_LINK = "link"
TYPE_ERROR = "error"

TYPE_MARKS = {
    TYPE_DIRECTORY: "DIR",
    TYPE_FILE: "FILE",
    TYPE_LINK: "LNK",
    TYPE_ERROR: "ERR",
}

TYPE_ORDER = {TYPE_DIRECTORY: 0, TYPE_LINK: 1, TYPE_FILE: 2, TYPE_ERROR: 3}

ATTRIBUTE_FLAGS = ("hidden", "system", "readonly")


def _new_attributes() -> Dict[str, bool]:
    return {"hidden": False, "system": False, "readonly": False}


def _new_total() -> Dict[str, Any]:
    return {
        "files": 0,
        "directories": 0,
        "size": 0,
        "attributes": {"hidden": 0, "system": 0, "readonly": 0},
    }


# =============================================================================
# Этап I — базовые утилиты
# =============================================================================

def is_windows_os() -> bool:
    """Проверка что программа запущена на Windows"""

    os_name = platform.system()
    if os_name == 'Windows':
        return True
    else:
        return False


def validate_windows_path(path: PathString) -> Tuple[bool, str]:
    """Проверка корректности Windows пути"""

    list_error = []
    error = ""
    not_prohibited_characters = True
    exists = True
    length_path = True
    prohibited_characters = ["/", ":", "*", "?", '"', "<", ">", "|"]

    if not isinstance(path, (Path, str)):
        return False, "некорректный тип пути"

    path_string = str(path)

    drive, tail = os.path.splitdrive(path_string)

    if len(path_string) > 260:
        length_path = False
        error = "слишком длинный путь"
        list_error.append(error)

    for ch in prohibited_characters:
        if ch in tail:
            not_prohibited_characters = False

    if not not_prohibited_characters:
        error = "путь с файлом содержит недопустимые символы"
        list_error.append(error)

    if drive:
        if len(drive) != 2 or not drive[0].isalpha() or drive[1] != ":":
                error = "путь с файлом содержит недопустимые символы"
                not_prohibited_characters = False
                list_error.append(error)

    if not os.path.exists(path):
        exists = False
        error = "путь не найден"
        list_error.append(error)

    valid = not_prohibited_characters and length_path and exists

    return valid, "; ".join(list_error)


def format_size(size_bytes: int) -> str:
    """Форматирование размера файла в читаемом виде для Windows"""

    if size_bytes < 1024:
        return f"{size_bytes} B"
    elif size_bytes >= 1024:
        size = round((size_bytes / 1024), 1)

        if size < 1024:
            return f"{size} KB"
        else:
            size = round((size / 1024), 1)

            if size < 1024:
                return f"{size} MB"
            else:
                return f"{round((size / 1024), 1)} GB"


def get_parent_path(path: PathString) -> str:
    """Получение родительского каталога с учетом Windows путей"""

    drive, tail = os.path.splitdrive(path)

    if path == drive:
        return path
    else:
        return os.path.dirname(path)


def safe_windows_listdir(path: PathString) -> List[str]:
    """Безопасное получение содержимого каталога в Windows"""

    try:
        return os.listdir(_fs_path(str(path)))
    except FileNotFoundError:
        return []
    except PermissionError:
        return []
    except OSError:
        return []


def get_windows_attributes(path: PathString) -> int:
    """
    Битовая маска атрибутов файла Windows (FILE_ATTRIBUTE_*).

    Используется os.stat (st_file_attributes), а если атрибуты недоступны —
    WinAPI GetFileAttributesW. Возвращает 0, если атрибуты получить нельзя
    (в т.ч. на не-Windows системах).
    """

    path_string = str(path)
    stat_result: Optional[os.stat_result] = None

    try:
        stat_result = os.stat(_fs_path(path_string), follow_symlinks=False)
    except (OSError, ValueError):
        stat_result = None

    attributes = getattr(stat_result, "st_file_attributes", None)
    if attributes is not None:
        return int(attributes)

    kernel32 = getattr(getattr(ctypes, "windll", None), "kernel32", None)
    if kernel32 is not None:
        try:
            value = int(kernel32.GetFileAttributesW(path_string))
        except (OSError, AttributeError):
            value = INVALID_FILE_ATTRIBUTES
        if value not in (INVALID_FILE_ATTRIBUTES, -1):
            return value

    return 0


def _decode_attributes(attributes: int, name: str,
                       stat_result: Optional[os.stat_result] = None
                       ) -> Dict[str, bool]:
    """
    Расшифровка маски атрибутов Windows в словарь флагов.

    Вне Windows атрибуты FILE_ATTRIBUTE_* недоступны, поэтому для отладки
    используется эмуляция: скрытые — файлы вида ".name", только для чтения —
    файлы без бита записи.
    """

    hidden = bool(attributes & FILE_ATTRIBUTE_HIDDEN)
    system = bool(attributes & FILE_ATTRIBUTE_SYSTEM)
    readonly = bool(attributes & FILE_ATTRIBUTE_READONLY)

    if not is_windows_os():
        hidden = hidden or name.startswith(".")
        if stat_result is not None:
            readonly = readonly or not (stat_result.st_mode & 0o222)

    return {"hidden": hidden, "system": system, "readonly": readonly}


def is_hidden_windows_file(path: PathString) -> bool:
    """Проверка является ли файл скрытым в Windows"""

    path_string = str(path)
    attributes = get_windows_attributes(path_string)

    return _decode_attributes(
        attributes, os.path.basename(path_string)
    )["hidden"]


# =============================================================================
# Вспомогательные функции для Windows-путей (этап II)
# =============================================================================

def _is_extended_path(path: str) -> bool:
    """Путь уже содержит префикс \\\\?\\ или \\\\.\\ (расширенная длина)."""
    return path.startswith("\\\\?\\") or path.startswith("\\\\.\\")


def _strip_extended_prefix(path: str) -> str:
    """Убирает префикс \\\\?\\ / \\\\?\\UNC\\, возвращая обычный путь."""

    unc_prefix = "\\\\?\\UNC\\"
    if path.upper().startswith(unc_prefix):
        return "\\\\" + path[len(unc_prefix):]

    if _is_extended_path(path):
        return path[4:]

    return path


def _restore_extended_prefix(path: str, prefix: str = "\\\\?\\") -> str:
    """Добавляет префикс расширенной длины (для UNC — \\\\?\\UNC\\)."""
    if path.startswith("\\\\"):
        return prefix + "UNC\\" + path[2:]
    return prefix + path


def _strip_trailing_separator(path: str) -> str:
    """
    Убирает завершающие разделители ("\\" и "/").
    Корень диска "C:\\" и корень UNC "\\\\server\\share" не изменяются.
    """

    stripped = path.rstrip("\\/")
    if not stripped:
        return path
    if ntpath.splitdrive(stripped)[1] == "":
        return path
    return stripped


def _windows_parent(path: str) -> str:
    """
    Родительский каталог по правилам Windows (C:\\ -> "" — корень).
    Возвращает пустую строку, если path уже является корнем.
    """

    parent = ntpath.dirname(path)
    if not parent or parent == path:
        return ""
    return parent


def _join_windows_path(parent: str, name: str) -> str:
    if parent.endswith(("\\", "/")):
        return parent + name
    return parent + "\\" + name


def _is_absolute_windows_path(path: str) -> bool:
    """Абсолютный ли путь: с буквой диска, UNC-сервером или префиксом."""
    drive, tail = ntpath.splitdrive(path)
    is_unc = drive.startswith("\\\\")
    return is_unc or (bool(drive) and tail.startswith(("\\", "/")))


def _fs_path(path: str) -> str:
    """
    Путь для обращений к файловой системе: на Windows длинные пути
    получают префикс \\\\?\\, иначе путь возвращается без изменений.
    """
    if len(path) > WINDOWS_MAX_PATH and is_windows_os():
        return resolve_long_paths_recursive(path)
    return path


def _path_key(path: PathString) -> str:
    """Ключ пути без учёта регистра — для защиты от повторных посещений."""
    return os.path.normcase(os.path.abspath(str(path)))


def _describe_os_error(error: OSError) -> str:
    """Человекочитаемое описание Windows-ошибки файловой системы."""
    winerror = getattr(error, "winerror", None)

    if isinstance(error, PermissionError):
        return "отказано в доступе"
    if isinstance(error, FileNotFoundError):
        return "не найден"
    if winerror == 206:            # ERROR_FILENAME_EXCED_RANGE
        return "слишком длинный путь"
    return str(error)


# =============================================================================
# Этап II, задание 1 — рекурсивный валидатор путей Windows
# =============================================================================

def _check_path_component(name: str, is_extended: bool) -> List[str]:
    """Проверка одного имени (компонента пути) по правилам Windows."""

    problems: List[str] = []
    if not name:
        return problems

    forbidden = sorted({ch for ch in name
                        if ch in PROHIBITED_CHARACTERS and ch != "/"})
    if forbidden:
        listed = ", ".join("'{0}'".format(ch) for ch in forbidden)
        problems.append(
            "недопустимые символы {0} в имени '{1}'".format(listed, name))

    if any(ord(ch) < 32 for ch in name):
        problems.append(
            "управляющие символы в имени '{0}'".format(name))

    if is_extended:
        # Для путей с префиксом \\?\ зарезервированные имена и завершающие
        # точки/пробелы допустимы.
        return problems

    stem = name.split(".", 1)[0].strip().upper()
    if stem in WINDOWS_RESERVED_NAMES:
        problems.append(
            "зарезервированное имя устройства '{0}'".format(name))

    if name != name.rstrip(" ."):
        problems.append(
            "имя '{0}' оканчивается пробелом или точкой".format(name))

    return problems


def _check_drive_spec(path: str) -> List[str]:
    """Проверка корня пути: буква диска "C:" или UNC-ресурс "\\\\server"."""
    drive, _tail = ntpath.splitdrive(path)

    if not drive or drive.startswith("\\\\"):
        return []

    if len(drive) == 2 and drive[0].isalpha() and drive[1] == ":":
        return []

    return ["некорректное обозначение диска '{0}'".format(drive)]


def validate_windows_path_recursive(path: PathString, depth: int = 0
                                    ) -> Tuple[bool, List[str]]:
    """
    Рекурсивная проверка пути и всех его родительских каталогов в Windows.
    Возвращает (валидность, список проблемных участков пути).

    Проверяются сам путь и каждый его родительский каталог до корня.
    Для "C:\\Users\\Admin\\documents" проверяются:
        "C:\\Users\\Admin\\documents", "C:\\Users\\Admin",
        "C:\\Users", "C:\\"
    На каждом уровне проверяются запрещённые символы имени, длина пути
    и существование. depth — текущая глубина рекурсии; при превышении
    WINDOWS_MAX_RECURSION_DEPTH проверка прекращается (защита от
    бесконечного спуска).

    Пример результата:
        (False, ["C:\\Users\\Ad|min: недопустимые символы '|' "
                 "в имени 'Ad|min'",
                 "C:\\Users\\Ad|min: путь не найден"])
    """

    if not isinstance(path, (str, Path)):
        return False, ["некорректный тип пути"]

    path_string = str(path).strip()
    if len(path_string) >= 2 and path_string[0] == path_string[-1] == '"':
        path_string = path_string[1:-1].strip()
    if not path_string:
        return False, ["пустой путь"]

    if depth > WINDOWS_MAX_RECURSION_DEPTH:
        return False, [
            "{0}: превышена максимальная глубина рекурсии ({1})".format(
                path_string, WINDOWS_MAX_RECURSION_DEPTH)
        ]

    is_extended = _is_extended_path(path_string)
    plain_path = _strip_extended_prefix(path_string)
    max_length = (WINDOWS_EXTENDED_MAX_PATH if is_extended
                  else WINDOWS_MAX_PATH)

    problems: List[str] = []

    # 1. Запрещённые символы и недопустимые имена — проверяем последний
    #    компонент текущего уровня (каждый компонент проверяется один раз).
    component = ntpath.basename(plain_path)
    for problem in _check_path_component(component, is_extended):
        problems.append("{0}: {1}".format(path_string, problem))

    # Косая черта в Windows-пути недопустима — проверяем на верхнем уровне,
    # иначе одна ошибка повторялась бы для каждого родительского каталога.
    if depth == 0 and "/" in plain_path:
        problems.append(
            "{0}: недопустимый символ '/' (в Windows разделитель — '\\')"
            .format(path_string))

    # 2. Длина пути (260 для обычных, 32767 для путей с префиксом \\?\).
    if len(plain_path) > max_length:
        problems.append(
            "{0}: длина пути {1} превышает максимум {2}".format(
                path_string, len(plain_path), max_length))

    # 3. Корень пути (буква диска / UNC) проверяется только один раз.
    parent = _windows_parent(plain_path)
    if not parent:
        for problem in _check_drive_spec(plain_path):
            problems.append("{0}: {1}".format(path_string, problem))

    # 4. Существование текущего уровня.
    if not os.path.exists(path_string):
        problems.append("{0}: путь не найден".format(path_string))

    # 5. Рекурсивный подъём к родительскому каталогу.
    if parent:
        parent_path = (_restore_extended_prefix(parent) if is_extended
                       else parent)
        _parent_valid, parent_problems = validate_windows_path_recursive(
            parent_path, depth + 1)
        problems.extend(parent_problems)

    return not problems, problems


# =============================================================================
# Этап II, задание 3 — рекурсивный обработчик длинных путей Windows
# =============================================================================

def _needs_extended_prefix(path: str) -> bool:
    return len(path) > WINDOWS_MAX_PATH


def _add_extended_prefix(path: str, prefix: str = "\\\\?\\") -> str:
    """
    Добавляет префикс расширенной длины.
    Локальный путь:   C:\\very\\long      -> \\\\?\\C:\\very\\long
    Сетевой путь UNC: \\\\server\\share\\x -> \\\\?\\UNC\\server\\share\\x
    В расширенных путях допустимы только обратные слеши.
    """

    path = path.replace("/", "\\")

    if path.startswith("\\\\"):
        return prefix + "UNC\\" + path[2:]

    return prefix + path


def _resolve_long_path(path: str, prefix: str, depth: int) -> str:
    """
    Рекурсивная часть resolve_long_paths_recursive.
    Возвращает исходный путь без изменений, если префикс не потребовался.
    """

    if depth > WINDOWS_MAX_RECURSION_DEPTH:
        return path

    # Уже расширенный путь (\\?\ или \\.\) не изменяется.
    if _is_extended_path(path):
        return path

    original = path
    path = _strip_trailing_separator(path)
    parent = _windows_parent(path)

    if parent:
        # Сначала рекурсивно обрабатываем все родительские каталоги
        # (от корня к листу): если префикс получил родитель, он будет
        # и у текущего элемента. Затем присоединяем имя текущего элемента.
        resolved_parent = _resolve_long_path(parent, prefix, depth + 1)
        resolved = _join_windows_path(resolved_parent, ntpath.basename(path))
    else:
        resolved = path

    if _is_extended_path(resolved):
        return resolved.replace("/", "\\")

    # Префикс \\?\ требует абсолютного пути — относительные пути
    # не расширяются.
    if (_needs_extended_prefix(resolved)
            and _is_absolute_windows_path(resolved)):
        return _add_extended_prefix(resolved, prefix)

    return original


def resolve_long_paths_recursive(path: PathString,
                                 prefix: str = "\\\\?\\") -> str:
    """
    Рекурсивное преобразование длинных путей Windows с поддержкой UNC.

    Путь проверяется по уровням: сначала рекурсивно обрабатываются все
    родительские каталоги (до корня диска или UNC-ресурса), затем имя
    текущего элемента присоединяется к результату. Если итоговая длина
    пути превышает WINDOWS_MAX_PATH (260), добавляется префикс prefix
    (по умолчанию "\\\\?\\"); для сетевых путей используется форма
    "\\\\?\\UNC\\server\\share\\...".

    Примеры:
        "C:\\very\\long\\path\\..."  -> "\\\\?\\C:\\very\\long\\path\\..."
        "\\\\server\\share\\long\\.." -> "\\\\?\\UNC\\server\\share\\long\\.."
        "C:\\short"                  -> "C:\\short"   (без изменений)

    Уже расширенные пути (\\\\?\\, \\\\.\\) и относительные пути
    возвращаются без изменений. Возбуждает TypeError при недопустимом
    типе path.
    """

    if not isinstance(path, (str, Path)):
        raise TypeError(
            "path должен быть str или Path, получен {0}".format(
                type(path).__name__))

    return _resolve_long_path(str(path).strip(), str(prefix), 0)


# =============================================================================
# Этап II, задание 2 — рекурсивный сбор метаданных Windows
# =============================================================================

def _cached_stat(path: str, entry: Optional[os.DirEntry],
                 cache: Dict[str, Optional[os.stat_result]]
                 ) -> Optional[os.stat_result]:
    """
    os.stat без следования по ссылкам; результат кэшируется по ключу пути,
    чтобы не выполнять повторные системные вызовы (мемоизация).
    """

    key = _path_key(path)
    if key in cache:
        return cache[key]

    try:
        if entry is not None:
            stat_result: Optional[os.stat_result] = entry.stat(
                follow_symlinks=False)
        else:
            stat_result = os.stat(_fs_path(path), follow_symlinks=False)
    except (OSError, ValueError):
        stat_result = None

    cache[key] = stat_result
    return stat_result


def _entry_kind(path: str, entry: Optional[os.DirEntry],
                stat_result: Optional[os.stat_result]) -> str:
    """
    Тип элемента: directory / file / link.

    Символические ссылки и junction points (FILE_ATTRIBUTE_REPARSE_POINT)
    каталогов считаются ссылками и не обходятся — это защита от циклов.
    """

    attributes = 0
    if stat_result is not None:
        attributes = int(getattr(stat_result, "st_file_attributes", 0) or 0)

    if entry is not None:
        is_symlink = entry.is_symlink()
        is_dir = entry.is_dir(follow_symlinks=False)
    else:
        is_symlink = os.path.islink(path)
        is_dir = os.path.isdir(_fs_path(path))

    if is_symlink or (is_dir and attributes & FILE_ATTRIBUTE_REPARSE_POINT):
        return TYPE_LINK

    return TYPE_DIRECTORY if is_dir else TYPE_FILE


def _scan_directory(path: str) -> Tuple[List[os.DirEntry], Optional[str]]:
    """
    Содержимое каталога через os.scandir (один системный вызов на каталог).
    Возвращает (список элементов, описание ошибки или None).
    """

    try:
        with os.scandir(_fs_path(path)) as iterator:
            return list(iterator), None
    except OSError as error:
        return [], _describe_os_error(error)


def _has_entries(path: str) -> bool:
    """Есть ли в каталоге хотя бы один элемент (без чтения всего списка)."""
    try:
        with os.scandir(_fs_path(path)) as iterator:
            return next(iterator, None) is not None
    except OSError:
        return False


def _accumulate_child(stats: Dict[str, Any], total: Dict[str, Any],
                      child: Dict[str, Any]) -> None:
    """Учитывает дочерний элемент в статистике уровня и всего поддерева."""

    kind = child["type"]

    if kind == TYPE_DIRECTORY:
        stats["directories"] += 1
        total["directories"] += 1
    elif kind == TYPE_LINK:
        stats["links"] += 1
        total["files"] += 1
    else:
        extension = child["extension"] or "no_extension"
        stats["files"] += 1
        stats["total_size"] += child["size"]
        entry = stats["extensions"].setdefault(
            extension, {"count": 0, "size": 0})
        entry["count"] += 1
        entry["size"] += child["size"]

        total["files"] += 1
        total["size"] += child["size"]

    for flag in ATTRIBUTE_FLAGS:
        if child["attributes"][flag]:
            stats["attributes"][flag] += 1
            total["attributes"][flag] += 1

    # Итоги поддерева дочернего элемента.
    child_total = child["total"]
    total["files"] += child_total["files"]
    total["directories"] += child_total["directories"]
    total["size"] += child_total["size"]
    for flag in ATTRIBUTE_FLAGS:
        total["attributes"][flag] += child_total["attributes"][flag]


def _collect_metadata_node(path: str, depth: int, context: Dict[str, Any],
                           entry: Optional[os.DirEntry] = None
                           ) -> Dict[str, Any]:
    """
    Рекурсивный обход одного элемента файловой системы.

    Возвращает узел дерева:
        name, path, type, depth, size, modified, extension, attributes,
        children, truncated, total — и для каталогов stats.
    """

    stat_result = _cached_stat(path, entry, context["stat_cache"])
    kind = _entry_kind(path, entry, stat_result)

    name = os.path.basename(path.rstrip("\\/")) or path
    is_directory = kind == TYPE_DIRECTORY

    size = 0
    modified: Optional[float] = None
    attributes_mask = 0
    if stat_result is not None:
        if not is_directory:
            size = int(stat_result.st_size)
        modified = stat_result.st_mtime
        attributes_mask = int(
            getattr(stat_result, "st_file_attributes", 0) or 0)

    extension = "" if is_directory else os.path.splitext(name)[1].lower()

    node: Dict[str, Any] = {
        "name": name,
        "path": path,
        "type": kind,
        "depth": depth,
        "size": size,
        "modified": modified,
        "extension": extension,
        "attributes": _decode_attributes(attributes_mask, name,
                                         stat_result),
        "children": [],
        "truncated": False,
        "total": _new_total(),
    }

    context["max_depth_reached"] = max(context["max_depth_reached"], depth)

    if not is_directory:
        context["files_by_depth"][depth] += 1
        context["extensions_by_depth"][extension or "no_extension"][depth] += 1
        return node

    # Защита от циклов (junction points, символические ссылки).
    key = _path_key(path)
    if key in context["visited"]:
        node["error"] = "циклическая ссылка: каталог уже посещён"
        context["errors"].append(
            "{0}: повторное посещение пропущено".format(path))
        return node

    context["visited"].add(key)

    # Ограничение глубины рекурсии.
    if depth >= context["max_depth"]:
        node["truncated"] = _has_entries(path)
        if node["truncated"]:
            context["truncated"] = True
        return node

    entries, error = _scan_directory(path)
    if error is not None:
        node["error"] = error
        context["errors"].append("{0}: {1}".format(path, error))
        return node

    stats: Dict[str, Any] = {
        "files": 0,
        "directories": 0,
        "links": 0,
        "total_size": 0,
        "attributes": {"hidden": 0, "system": 0, "readonly": 0},
        "extensions": {},
    }
    total = node["total"]

    for child_entry in entries:
        child_path = os.path.join(path, child_entry.name)
        child_node = _collect_metadata_node(
            child_path, depth + 1, context, child_entry)
        node["children"].append(child_node)
        _accumulate_child(stats, total, child_node)

    node["children"].sort(
        key=lambda child: (TYPE_ORDER.get(child["type"], 2),
                           child["name"].lower()))
    node["stats"] = stats

    return node


def _error_node(path: str, message: str) -> Dict[str, Any]:
    """Узел-заглушка для пути, который не удалось открыть."""

    return {
        "name": os.path.basename(path.rstrip("\\/")) or path,
        "path": path,
        "type": TYPE_ERROR,
        "depth": 0,
        "size": 0,
        "modified": None,
        "extension": "",
        "attributes": _new_attributes(),
        "children": [],
        "truncated": False,
        "error": message,
        "total": _new_total(),
    }


def _metadata_summary(root: str, node: Dict[str, Any],
                      context: Dict[str, Any]) -> Dict[str, Any]:
    """Сводка по всему обходу (прикрепляется к корневому узлу)."""

    total = node["total"]

    extensions_by_depth = {
        extension: dict(sorted(by_depth.items()))
        for extension, by_depth in sorted(
            context["extensions_by_depth"].items(),
            key=lambda item: (-sum(item[1].values()), item[0]))
    }

    return {
        "root": root,
        "type": node["type"],
        "max_depth": context["max_depth"],
        "max_depth_reached": context["max_depth_reached"],
        "truncated": context["truncated"],
        "files": total["files"],
        "directories": total["directories"],
        "total_size": total["size"],
        "attributes": dict(total["attributes"]),
        "files_by_depth": dict(sorted(context["files_by_depth"].items())),
        "extensions_by_depth": extensions_by_depth,
        "errors": list(context["errors"]),
    }


def collect_windows_metadata_recursive(path: PathString,
                                       max_depth: int = 10) -> Dict[str, Any]:
    """
    Рекурсивный сбор метаданных файловой системы Windows.

    Обходит каталоги до глубины max_depth (0 — только сам корень) и
    возвращает вложенный словарь — дерево каталогов с уровнями вложенности,
    статистикой атрибутов и распределением типов файлов на каждом уровне:

        {
            "name": "Folder", "path": "C:\\Users\\...\\Folder",
            "type": "directory", "depth": 0, "size": 0, "modified": ...,
            "extension": "", "truncated": False,
            "attributes": {"hidden": False, "system": False,
                           "readonly": False},
            "stats": {              # статистика непосредственного содержимого
                "files": 2, "directories": 1, "links": 0, "total_size": 1024,
                "attributes": {"hidden": 0, "system": 0, "readonly": 1},
                "extensions": {".txt": {"count": 2, "size": 1024}},
            },
            "total": {             # итоги по всему поддереву
                "files": 5, "directories": 3, "size": 4096,
                "attributes": {"hidden": 1, "system": 0, "readonly": 1},
            },
            "children": [ ...такие же узлы... ],
            "summary": {           # сводка обхода (только у корня)
                "root": ..., "max_depth": 10, "max_depth_reached": 3,
                "truncated": False, "files": 5, "directories": 3,
                "total_size": 4096, "attributes": {...},
                "files_by_depth": {1: 2, 2: 1, 3: 2},
                "extensions_by_depth": {".txt": {1: 1, 3: 2}, ...},
                "errors": ["C:\\...\\secret: отказано в доступе"],
            },
        }

    Особенности:
        * symlink / junction point не обходятся (защита от циклов), при
          этом "truncated": True помечает каталоги, обрезанные по max_depth;
        * результаты os.stat кэшируются в пределах одного обхода;
        * на Windows пути длиннее 260 символов получают префикс \\\\?\\;
        * каталоги, к которым отказано в доступе, попадают в "errors";
        * глубина рекурсии ограничена WINDOWS_MAX_RECURSION_DEPTH.
    """

    if not isinstance(path, (str, Path)):
        raise TypeError(
            "path должен быть str или Path, получен {0}".format(
                type(path).__name__))

    root = str(path).strip()
    if len(root) >= 2 and root[0] == root[-1] == '"':
        root = root[1:-1].strip()
    if not root:
        raise ValueError("пустой путь")

    root = _strip_trailing_separator(root)
    if not ntpath.isabs(root):
        root = os.path.abspath(root)

    try:
        max_depth = int(max_depth)
    except (TypeError, ValueError):
        max_depth = 10
    max_depth = max(0, min(max_depth, WINDOWS_MAX_RECURSION_DEPTH))

    context: Dict[str, Any] = {
        "max_depth": max_depth,
        "stat_cache": {},
        "visited": set(),
        "errors": [],
        "files_by_depth": defaultdict(int),
        "extensions_by_depth": defaultdict(lambda: defaultdict(int)),
        "max_depth_reached": 0,
        "truncated": False,
    }

    fs_root = _fs_path(root)
    if not os.path.exists(fs_root):
        context["errors"].append("{0}: путь не найден".format(root))
        node = _error_node(root, "путь не найден")
    else:
        node = _collect_metadata_node(root, 0, context)

    node["summary"] = _metadata_summary(root, node, context)
    return node


def _iter_tree_lines(node: Dict[str, Any], prefix: str = "",
                     is_last: bool = True, is_root: bool = False
                     ) -> Iterator[str]:
    """Генератор строк дерева каталогов (├── / └──)."""

    if is_root:
        connector = ""
        child_prefix = ""
    else:
        connector = "└── " if is_last else "├── "
        child_prefix = prefix + ("    " if is_last else "│   ")

    parts = [node["name"], "[{0}]".format(
        TYPE_MARKS.get(node["type"], "?"))]

    if node["type"] == TYPE_FILE:
        parts.append(format_size(node["size"]))
    elif node["type"] == TYPE_DIRECTORY and "stats" in node:
        stats = node["stats"]
        parts.append("файлов: {0}, папок: {1}".format(
            stats["files"], stats["directories"]))

    if node.get("truncated"):
        parts.append("…(обрезано по глубине)")
    if node.get("error"):
        parts.append("[!] {0}".format(node["error"]))

    marks = "".join(flag[0].upper() for flag in ATTRIBUTE_FLAGS
                    if node["attributes"][flag])
    if marks:
        parts.append("<{0}>".format(marks))

    yield prefix + connector + " ".join(parts)

    children = node.get("children", [])
    for index, child in enumerate(children):
        yield from _iter_tree_lines(
            child, child_prefix, index == len(children) - 1)


def format_metadata_report(metadata: Dict[str, Any],
                           max_tree_lines: int = 200) -> str:
    """
    Текстовый отчёт по результату collect_windows_metadata_recursive:
    сводка, распределение файлов по уровням и дерево каталогов
    (не более max_tree_lines строк).
    """

    summary = metadata.get("summary", {})
    attributes = summary.get("attributes", {})
    lines: List[str] = []

    lines.append("=== Метаданные: {0} ===".format(
        summary.get("root", metadata.get("path", ""))))
    lines.append("  Глубина обхода: до {0} (достигнута {1})".format(
        summary.get("max_depth", 0), summary.get("max_depth_reached", 0)))
    if summary.get("truncated"):
        lines.append("  [!] Обход остановлен: достигнута максимальная глубина")
    lines.append("  Файлов: {0} | Каталогов: {1} | Объём: {2}".format(
        summary.get("files", 0), summary.get("directories", 0),
        format_size(summary.get("total_size", 0))))
    lines.append("  Скрытых: {0} | Системных: {1} | Только для чтения: {2}"
                 .format(attributes.get("hidden", 0),
                         attributes.get("system", 0),
                         attributes.get("readonly", 0)))

    files_by_depth = summary.get("files_by_depth", {})
    if files_by_depth:
        lines.append("  Файлы по уровням вложенности: " + ", ".join(
            "уровень {0}: {1}".format(depth, count)
            for depth, count in files_by_depth.items()))

    extensions_by_depth = summary.get("extensions_by_depth", {})
    if extensions_by_depth:
        lines.append("  Типы файлов (распределение по уровням):")
        for extension, by_depth in itertools.islice(
                extensions_by_depth.items(), 10):
            total = sum(by_depth.values())
            detail = ", ".join("ур.{0}: {1}".format(depth, count)
                               for depth, count in by_depth.items())
            lines.append("    {0:<14} всего {1:>4}   ({2})".format(
                extension, total, detail))
        if len(extensions_by_depth) > 10:
            lines.append("    ... ещё {0} типов".format(
                len(extensions_by_depth) - 10))

    errors = summary.get("errors", [])
    for error in errors[:10]:
        lines.append("  [!] " + error)
    if len(errors) > 10:
        lines.append("  [!] ... ещё {0} ошибок".format(len(errors) - 10))

    lines.append("")
    lines.append("  Дерево (H — скрытый, S — системный, R — только чтение):")
    tree_lines = list(itertools.islice(
        _iter_tree_lines(metadata, is_root=True), max_tree_lines))
    lines.extend("  " + line for line in tree_lines)
    if len(tree_lines) >= max_tree_lines:
        lines.append("  ... (вывод дерева ограничен {0} строками)".format(
            max_tree_lines))

    return "\n".join(lines)
