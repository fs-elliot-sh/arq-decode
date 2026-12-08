# 📖 Архитектура и описание проекта Arq Decode

## О проекте
**Arq Decode** — инструмент для декомпиляции, реверс-инжиниринга и статического анализа исполняемых файлов под Windows:
- **.NET-сборки:** Декомпиляция в читаемый C# и реконструкция целых решений Visual Studio (`.csproj`).
- **Нативные PE-файлы (x86/x64):** Разбор секций, импортов/экспортов, дизассемблирование через библиотеку `Iced`.
- **Python / PyInstaller:** Обнаружение упакованных бинарников, извлечение CArchive / PYZ, реконструкция `.pyc` заголовков и декомпиляция в исходный Python-код через `pycdc` (Decompyle++).
- **Rust-бинарники:** Реконструкция структуры проекта, деманглинг символов (`_ZN` и `_R`), извлечение дерева зависимостей/крейтов с точными версиями (генерация `Cargo.toml`), иерархии модулей и `.rs` файлов, точек паники и ассертов (`assert!`), строковых литералов.

---

## Проекты решения

| Проект | Целевая платформа | Описание |
|---|---|---|
| `ArqDecode.Core` | `net8.0` | Базовая логика декомпиляции, PE-анализа, PyInstaller и определения языка. |
| `ArqDecode.Cli` | `net8.0-windows` | Консольная утилита `arqdecode.exe`. Поддерживает команды и интерактивный REPL. |
| `ArqDecode.Gui` | `net8.0-windows` (WPF) | Графический интерфейс `ArqDecodeGui.exe` с деревом сборок и подсветкой кода. |

---

## Важные команды CLI
- `arqdecode info <file>` — общая информация и PE-заголовки.
- `arqdecode lang <file>` — определение компилятора/упаковщика (.NET, Python, Go, Rust, C++).
- `arqdecode hash <file>` — MD5/SHA-256 для .NET и native PE; для native также Imphash и энтропия секций.
- `arqdecode report <file> [-o <out.json>]` — локальный JSON-отчёт схемы 1: метаданные, язык/признаки, хэши и секции; существующий output не перезаписывается.
- `arqdecode decompile <file> [-o <out>] [--project]` — декомпиляция .NET сборки.
- `arqdecode disasm <file> [-s <section>] [-n <N>]` — дизассемблирование нативного кода.
- `arqdecode code <file> [-o <out>]` — извлечение и декомпиляция Python-скрипта или реконструкция структуры/кода Rust.
- `arqdecode extract <file> [-o <dir>]` — распаковка всех файлов из PyInstaller.
- `arqdecode repl` — запуск интерактивного меню.

---

## Требования для сборки
- **.NET SDK 8.0**
- Сборка выполняется командой `dotnet publish` с флагами:
  `-c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o dist`
