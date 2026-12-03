//! Shared positional IO over borrowed original descriptors, with no path opens.
use std::{fs::File, io, os::unix::fs::FileExt, time::Instant};

fn check_deadline(deadline: Option<Instant>) -> io::Result<()> {
    if deadline.is_some_and(|end| Instant::now() >= end) {
        return Err(io::Error::other("original positional IO absolute deadline"));
    }
    Ok(())
}

pub(crate) fn read_until_eof(file: &File, output: &mut [u8], offset: u64) -> io::Result<usize> {
    read_until_eof_inner(file, output, offset, None)
}
pub(crate) fn read_until_eof_until(
    file: &File,
    output: &mut [u8],
    offset: u64,
    deadline: Instant,
) -> io::Result<usize> {
    read_until_eof_inner(file, output, offset, Some(deadline))
}
fn read_until_eof_inner(
    file: &File,
    output: &mut [u8],
    offset: u64,
    deadline: Option<Instant>,
) -> io::Result<usize> {
    check_deadline(deadline)?;
    offset
        .checked_add(output.len() as u64)
        .ok_or_else(|| io::Error::other("original read offset overflow"))?;
    let mut done = 0;
    while done < output.len() {
        check_deadline(deadline)?;
        match file.read_at(&mut output[done..], offset + done as u64) {
            Ok(0) => break,
            Ok(count) => done += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    check_deadline(deadline)?;
    Ok(done)
}

pub(crate) fn write_all(file: &File, input: &[u8], offset: u64) -> io::Result<()> {
    write_all_inner(file, input, offset, None)
}
pub(crate) fn write_all_until(
    file: &File,
    input: &[u8],
    offset: u64,
    deadline: Instant,
) -> io::Result<()> {
    write_all_inner(file, input, offset, Some(deadline))
}
fn write_all_inner(
    file: &File,
    input: &[u8],
    offset: u64,
    deadline: Option<Instant>,
) -> io::Result<()> {
    check_deadline(deadline)?;
    offset
        .checked_add(input.len() as u64)
        .ok_or_else(|| io::Error::other("original write offset overflow"))?;
    let mut done = 0;
    while done < input.len() {
        check_deadline(deadline)?;
        match file.write_at(&input[done..], offset + done as u64) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "original descriptor write stopped",
                ))
            }
            Ok(count) => done += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    check_deadline(deadline)?;
    Ok(())
}
