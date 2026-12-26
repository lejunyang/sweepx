//! Help text for people. Argument parsing itself never depends on the language.
//!
//! The derived documentation of each command stays the long English reference. The top level is
//! short in both languages, and commands that people use directly are described in Chinese too.

use std::ffi::OsString;

use clap::{Arg, ArgAction, Command};
use sweepx_core::parse_locale_override;
use sweepx_i18n::{Locale, detect_locale};

/// The language for help, which is printed before arguments are parsed.
pub(crate) fn locale(arguments: impl IntoIterator<Item = OsString>) -> Locale {
    let mut arguments = arguments.into_iter();
    let mut explicit = None;
    while let Some(argument) = arguments.next() {
        let Some(argument) = argument.to_str() else {
            continue;
        };
        let value = match argument.split_once('=') {
            Some(("--locale", value)) => Some(value.to_owned()),
            None if argument == "--locale" => {
                arguments.next().and_then(|value| value.into_string().ok())
            }
            _ => None,
        };
        if let Some(value) = value {
            explicit = parse_locale_override(&value).ok();
        }
    }
    detect_locale(explicit).locale()
}

/// Commands that no longer exist, and what does their job now.
const REMOVED: [Text; 8] = [
    text(
        "trash",
        "改用 sweepx rm，可以一次写几个路径",
        "use sweepx rm, which takes several paths",
    ),
    text(
        "delete",
        "改用 sweepx rm --permanent",
        "use sweepx rm --permanent",
    ),
    text(
        "status",
        "扫描直接输出结果，不再保存记录",
        "a scan prints its result and keeps no record",
    ),
    text(
        "cancel",
        "要停止扫描，在界面里按 c，或者按 Ctrl+C",
        "to stop a scan press c on the screen, or Ctrl+C",
    ),
    text(
        "explain",
        "sweepx junk 会写明每一项为什么能清理",
        "sweepx junk says why each item can be cleaned",
    ),
    text(
        "cleaner",
        "垃圾位置用 sweepx junk 查看",
        "sweepx junk lists the known places",
    ),
    text(
        "cache",
        "它检查的那份缓存已经不用了",
        "the cache it checked is no longer kept",
    ),
    text(
        "capabilities",
        "能做什么见 sweepx --help",
        "sweepx --help lists what it can do",
    ),
];

/// Says what replaced a command that older scripts may still call.
pub(crate) fn removed_command(word: &str, locale: Locale) -> Option<String> {
    let entry = REMOVED.iter().find(|entry| entry.id == word)?;
    Some(match locale {
        Locale::ZhCn => format!("命令 {word} 已经去掉了：{}", entry.zh),
        Locale::EnUs => format!("The command {word} was removed: {}", entry.en),
    })
}

struct Text {
    id: &'static str,
    zh: &'static str,
    en: &'static str,
}

const fn text(id: &'static str, zh: &'static str, en: &'static str) -> Text {
    Text { id, zh, en }
}

const GENERAL: [Text; 11] = [
    text(
        "folders",
        "要打开的目录，不写就是整个系统盘",
        "Folders to open; without any, the whole system disk",
    ),
    text("large", "先打开大文件页", "Open the large files page first"),
    text(
        "duplicates",
        "先打开重复文件页",
        "Open the duplicates page first",
    ),
    text(
        "format",
        "输出格式：human 给人看，json 和 ndjson 给脚本用",
        "Output for people (human) or scripts (json, ndjson)",
    ),
    text(
        "locale",
        "界面语言：zh-CN 或 en-US",
        "Language: zh-CN or en-US",
    ),
    text(
        "unit",
        "大小的单位：auto、b、kib、mib、gib、tib",
        "Unit for sizes",
    ),
    text(
        "sort",
        "排序：size 按大小（默认），path 按路径",
        "Order by size or by path",
    ),
    text(
        "state_dir",
        "保存 SweepX 自己记录的目录（绝对路径）",
        "Folder for SweepX's own records (absolute path)",
    ),
    text(
        "elevate",
        "申请管理员权限后再运行，扫描更快；不影响能删什么",
        "Ask for administrator rights to scan faster; what can be deleted stays the same",
    ),
    text(
        "full_disk_access",
        "先打开系统设置，等你给出“完全磁盘访问权限”再扫描",
        "Open System Settings and wait for Full Disk Access before scanning",
    ),
    text("help", "显示帮助", "Print help"),
];

/// A command, what it does, and its arguments by identifier.
type Translation = (
    &'static str,
    &'static str,
    &'static [(&'static str, &'static str)],
);

/// Commands that stay in the list, in Chinese. English is their derived documentation.
const COMMANDS: [Translation; 3] = [
    (
        "scan",
        "输出目录大小、大文件或重复文件，适合脚本使用",
        &[
            ("tui", "在终端里浏览结果，不输出文字"),
            ("large_files", "列出最大的文件"),
            ("duplicates", "读取内容，找出重复文件"),
            ("min_duplicate_bytes", "重复文件的最小字节数，默认 1 MiB"),
            ("duplicate_read_bytes", "最多读取多少字节的内容，默认 1 TiB"),
            (
                "duplicate_max_files",
                "最多比对多少个文件，超过时先放弃最小的",
            ),
            (
                "duplicate_deadline_ms",
                "比对内容的时限，毫秒，默认 300000；加 --tui 时没有时限",
            ),
            ("min_file_bytes", "大文件的最小字节数，默认 100 MiB"),
            ("top_files", "最多列出多少个大文件"),
            ("roots", "要扫描的目录，不写就是整个系统盘"),
        ],
    ),
    (
        "junk",
        "列出已知的垃圾，加 --trash 可以移到回收站",
        &[
            ("tui", "在终端里查看和选择"),
            ("timings", "在标准错误输出各阶段用时"),
            ("details", "同时列出垃圾目录里面更细的项目"),
            ("system", "常规清理：只看已知的缓存位置（默认）"),
            ("deep", "深度清理：扫描整个系统盘"),
            ("rules", "只看这一类，写规则编号，可以重复"),
            (
                "clean_temp",
                "Linux：把很久没用的临时文件移到可恢复的隔离区，要在终端里确认",
            ),
            ("trash", "列出能移到回收站的项目，加 --yes 才真正移动"),
            ("yes", "移动 --trash 列出的项目，要在终端里运行"),
            ("include", "连这个重新下载很慢的目录也清理，可以重复"),
            (
                "quarantine_dir",
                "隔离区的位置，要和 /tmp 不在同一个文件系统",
            ),
            ("roots", "只在这些目录里找项目垃圾"),
        ],
    ),
    (
        "rm",
        "把文件或目录移到回收站，加 --permanent 才永久删除",
        &[
            (
                "permanent",
                "永久删除，不进回收站，不能恢复；会列出内容，要在终端里确认",
            ),
            ("paths", "文件或目录，可以写几个，也可以写相对路径"),
        ],
    ),
];

/// Applies the help text for `locale` without changing what is accepted.
pub(crate) fn localized(command: Command, locale: Locale) -> Command {
    let zh = locale == Locale::ZhCn;
    let pick = |zh_text: &'static str, en: &'static str| if zh { zh_text } else { en };
    let mut command = command
        .about(pick(
            "看磁盘空间花在哪，清理垃圾、大文件和重复文件。\n直接运行会打开界面，用数字键换页；清理默认只移到回收站。",
            "See what fills a disk and clean up junk, large files and duplicates.\nWithout a command it opens a screen with a page for each; cleaning moves things to Trash.",
        ))
        .after_help(pick(
            "没有列出的命令照常可用，说明见 https://lejunyang.github.io/sweepx/cli",
            "Commands that are not listed still work: https://lejunyang.github.io/sweepx/en/cli",
        ))
        .disable_help_flag(true)
        .disable_version_flag(true)
        .arg(
            Arg::new("help")
                .short('h')
                .long("help")
                .global(true)
                .action(ArgAction::Help),
        )
        .arg(
            Arg::new("version")
                .short('V')
                .long("version")
                .help(pick("显示版本", "Print version"))
                .action(ArgAction::Version),
        );
    for item in &GENERAL {
        command = command.mut_arg(item.id, |argument| {
            describe(argument, pick(item.zh, item.en), zh)
        });
    }
    // A long text anywhere, even a hidden one, makes the whole list switch to its long form.
    command = command.mut_arg("relay_stdout_to", |argument| argument.long_help(None));
    // Each of these does something on one system only.
    command = command
        .mut_arg("elevate", |argument| argument.hide(!cfg!(windows)))
        .mut_arg("full_disk_access", |argument| {
            argument.hide(!cfg!(target_os = "macos"))
        });
    if zh {
        command = translate(command, "")
            .override_usage("sweepx [选项] [目录]...\n      sweepx [选项] <命令>")
            .mut_arg("folders", |argument| argument.value_name("目录"));
        for (name, about, arguments) in COMMANDS {
            if command.find_subcommand(name).is_none() {
                continue;
            }
            command = command.mut_subcommand(name, |mut subcommand| {
                for (id, help) in arguments {
                    subcommand = subcommand.mut_arg(id, |argument| describe(argument, help, true));
                }
                translate(subcommand.about(about).long_about(None), name)
            });
        }
        // Exists only once the command is built.
        command.build();
        command = command.mut_subcommand("help", |help| help.about("显示帮助"));
    }
    command
}

/// `replaces` also drops the generated English notes, because the text already covers them.
fn describe(argument: Arg, help: &'static str, replaces: bool) -> Arg {
    let argument = argument.help(help).long_help(None);
    if replaces && argument.get_action().takes_values() {
        argument.hide_default_value(true).hide_possible_values(true)
    } else {
        argument
    }
}

/// Chinese section headings around the generated argument list.
fn translate(command: Command, name: &str) -> Command {
    let commands = if name.is_empty() {
        "\n\n命令：\n{subcommands}"
    } else {
        ""
    };
    command.help_template(format!(
            "{{about}}\n\n用法：{{usage}}{commands}\n\n参数：\n{{positionals}}\n\n选项：\n{{options}}{{after-help}}\n"
        ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn is_chinese(text: Option<&clap::builder::StyledStr>) -> bool {
        text.is_some_and(|text| {
            text.to_string()
                .chars()
                .any(|letter| ('\u{4e00}'..='\u{9fff}').contains(&letter))
        })
    }

    #[test]
    fn listed_commands_and_arguments_are_all_translated() {
        let command = localized(crate::Cli::command(), Locale::ZhCn);
        assert!(is_chinese(command.get_about()));
        for argument in command.get_arguments().filter(|item| !item.is_hide_set()) {
            assert!(is_chinese(argument.get_help()), "{}", argument.get_id());
            assert!(argument.get_long_help().is_none());
        }
        let listed: Vec<_> = command
            .get_subcommands()
            .filter(|item| !item.is_hide_set())
            .collect();
        assert!(listed.len() >= 3);
        for subcommand in listed {
            let name = subcommand.get_name();
            assert!(is_chinese(subcommand.get_about()), "{name}");
            for argument in subcommand
                .get_arguments()
                .filter(|item| !item.is_hide_set())
            {
                let id = argument.get_id();
                assert!(is_chinese(argument.get_help()), "{name} {id}");
            }
        }
    }

    #[test]
    fn the_language_never_changes_what_is_accepted() {
        for locale in [Locale::ZhCn, Locale::EnUs] {
            localized(crate::Cli::command(), locale).debug_assert();
        }
        let ids = |locale| {
            let mut command = localized(crate::Cli::command(), locale);
            command.build();
            command
                .get_subcommands()
                .chain([&command])
                .flat_map(|command| {
                    let name = command.get_name();
                    let argument = move |item: &Arg| format!("{name} {}", item.get_id());
                    command.get_arguments().map(argument)
                })
                .collect::<std::collections::BTreeSet<_>>()
        };
        assert_eq!(ids(Locale::ZhCn), ids(Locale::EnUs));
    }

    #[test]
    fn help_follows_an_explicit_language_before_parsing() {
        let read = |arguments: &[&str]| locale(arguments.iter().map(OsString::from));
        assert_eq!(read(&["sweepx", "--locale", "zh-CN"]), Locale::ZhCn);
        assert_eq!(read(&["sweepx", "scan", "--locale=en-US"]), Locale::EnUs);
        assert_eq!(read(&["sweepx", "--locale=zh-CN", "-h"]), Locale::ZhCn);
    }
}
