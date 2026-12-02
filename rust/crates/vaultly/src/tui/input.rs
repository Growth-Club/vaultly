use rustix::event::{poll, PollFd, PollFlags, Timespec};
use std::io;

#[derive(Debug, PartialEq)]
pub(super) enum Key {
    Char(char),
    Paste(String),
    Up,
    Down,
    Left,
    Right,
    Home,
    Last,
    Delete,
    Enter,
    Tab,
    Backspace,
    EraseWord,
    EraseLeft,
    EraseRight,
    Cancel,
    Interrupt,
    End,
    Other,
}

fn byte() -> io::Result<Option<u8>> {
    // Avoid reading ahead into the next command's prompts on the shared terminal.
    let mut buf = [0];
    Ok((rustix::io::read(io::stdin(), &mut buf)? == 1).then_some(buf[0]))
}

pub(super) fn input_ready(millis: u32) -> io::Result<bool> {
    let stdin = io::stdin();
    let mut fds = [PollFd::new(&stdin, PollFlags::IN)];
    let timeout = Timespec {
        tv_sec: 0,
        tv_nsec: (millis * 1_000_000).into(),
    };
    Ok(poll(&mut fds, Some(&timeout))? != 0)
}

fn escape_byte() -> io::Result<Option<u8>> {
    if input_ready(40)? {
        byte()
    } else {
        Ok(None)
    }
}

fn paste() -> io::Result<Key> {
    const END: &[u8] = b"\x1b[201~";
    let mut bytes = Vec::new();
    let mut tail = [0; 6];
    let mut count = 0usize;
    while let Some(b) = byte()? {
        tail.rotate_left(1);
        tail[5] = b;
        if bytes.len() < 65536 + END.len() {
            bytes.push(b);
        }
        count += 1;
        if tail == END {
            if count > 65536 + END.len() {
                return Ok(Key::Other);
            }
            bytes.truncate(bytes.len() - END.len());
            let text = String::from_utf8_lossy(&bytes)
                .chars()
                .filter_map(|c| {
                    if c.is_whitespace() {
                        Some(' ')
                    } else if c.is_control() {
                        None
                    } else {
                        Some(c)
                    }
                })
                .collect();
            return Ok(Key::Paste(text));
        }
    }
    Ok(Key::End)
}

pub(super) fn read_key() -> io::Result<Key> {
    Ok(match byte()? {
        None | Some(4) => Key::End,
        Some(3) => Key::Interrupt,
        Some(8 | 127) => Key::Backspace,
        Some(23) => Key::EraseWord,
        Some(21) => Key::EraseLeft,
        Some(11) => Key::EraseRight,
        Some(1) => Key::Home,
        Some(5) => Key::Last,
        Some(9) => Key::Tab,
        Some(10 | 13) => Key::Enter,
        Some(27) => match escape_byte()? {
            None => Key::Cancel,
            Some(b'[' | b'O') => {
                let mut parameter = 0u32;
                loop {
                    match escape_byte()? {
                        Some(b'A') => break Key::Up,
                        Some(b'B') => break Key::Down,
                        Some(b'C') => break Key::Right,
                        Some(b'D') => break Key::Left,
                        Some(b'H') => break Key::Home,
                        Some(b'F') => break Key::Last,
                        Some(b'~') => {
                            break match parameter {
                                3 => Key::Delete,
                                1 | 7 => Key::Home,
                                4 | 8 => Key::Last,
                                200 => paste()?,
                                _ => Key::Other,
                            }
                        }
                        Some(c @ b'0'..=b'9') => {
                            parameter = parameter
                                .saturating_mul(10)
                                .saturating_add(u32::from(c - b'0'))
                        }
                        Some(0x20..=0x3f) => {}
                        _ => break Key::Other,
                    }
                }
            }
            _ => Key::Other,
        },
        Some(b @ 32..=126) => Key::Char(b as char),
        Some(b @ 0xc2..=0xf4) => {
            let len = b.leading_ones() as usize;
            let mut bytes = [b; 4];
            for slot in &mut bytes[1..len] {
                let Some(next) = byte()? else {
                    return Ok(Key::End);
                };
                *slot = next;
            }
            std::str::from_utf8(&bytes[..len])
                .ok()
                .and_then(|s| s.chars().next())
                .filter(|c| !c.is_control())
                .map(Key::Char)
                .unwrap_or(Key::Other)
        }
        _ => Key::Other,
    })
}
