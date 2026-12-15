//! Explicit read-only public configuration input, never a private-file proof.
//! The source directory and every file HANDLE remain the original objects.
use super::{current_user_file, invalid, GuardedReadFile, WindowsExistingDirectory};
use crate::{FileKey, WindowsOriginalCloseAttempt};
use std::{
    io::{self, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};

/// No creation, write, rename, ACL change, or raw HANDLE accessor is exposed.
pub struct WindowsPublicConfigurationSource {
    parent: Option<WindowsExistingDirectory>,
    file: Option<GuardedReadFile>,
    path: PathBuf,
    key: FileKey,
    security: Vec<u8>,
    parent_security: Vec<Vec<u8>>,
    bytes: Vec<u8>,
}

fn read(file: &GuardedReadFile) -> io::Result<Vec<u8>> {
    require_unnamed_stream(file)?;
    let length = file.reader().metadata()?.len();
    if !(1..=65536).contains(&length) {
        return Err(invalid("bounded public configuration source required"));
    }
    let mut reader = file.reader();
    reader.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::with_capacity(length as usize);
    reader.take(65537).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != length {
        return Err(invalid("public source changed while reading"));
    }
    Ok(bytes)
}

fn require_unnamed_stream(file: &GuardedReadFile) -> io::Result<()> {
    use std::{
        mem::{offset_of, size_of},
        os::windows::io::AsRawHandle,
    };
    use windows_sys::Win32::{
        Foundation::HANDLE,
        Storage::FileSystem::{FileStreamInfo, GetFileInformationByHandleEx, FILE_STREAM_INFO},
    };
    let mut buffer = vec![0u64; 8192];
    // SAFETY: aligned 64KiB output and live original file HANDLE.
    if unsafe {
        GetFileInformationByHandleEx(
            file.reader().as_raw_handle() as HANDLE,
            FileStreamInfo,
            buffer.as_mut_ptr().cast(),
            (buffer.len() * size_of::<u64>()) as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful stream info has an aligned first FILE_STREAM_INFO.
    let info = unsafe { &*buffer.as_ptr().cast::<FILE_STREAM_INFO>() };
    let offset = offset_of!(FILE_STREAM_INFO, StreamName);
    if info.NextEntryOffset != 0
        || info.StreamNameLength != 14
        || offset + 14 > buffer.len() * size_of::<u64>()
    {
        return Err(invalid("named public configuration streams refused"));
    }
    // SAFETY: exact bounded 7 UTF16 units in successful aligned output.
    let name = unsafe {
        std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>().add(offset).cast::<u16>(), 7)
    };
    if name != [58, 58, 36, 68, 65, 84, 65] {
        return Err(invalid(
            "only the unnamed configuration data stream is accepted",
        ));
    }
    Ok(())
}

impl WindowsPublicConfigurationSource {
    /// One fixed component beneath the exact held source root. This command is
    /// intentionally separate from all implicit private configuration readers.
    pub fn open(root: &Path, name: &str) -> io::Result<Self> {
        super::protected_artifact::private_config::safe_component(name)?;
        let parent = WindowsExistingDirectory::open(root, None)?;
        let file = match GuardedReadFile::open_retaining(&root.join(name)) {
            Ok(file) => file,
            Err(failure) => {
                let mut close = WindowsOriginalCloseAttempt::new();
                close.append_result(parent.close_retaining());
                if let Err(original) = close.finish() {
                    let _ = original.retain_and_report();
                }
                return Err(failure.retain_and_report());
            }
        };
        let checked = (|| {
            let key = file.key()?;
            let security = current_user_file::capture_configuration_source_security(
                file.reader(),
                false,
                true,
            )?;
            let parent_security = parent.configuration_source_security()?;
            let bytes = read(&file)?;
            Ok((key, security, parent_security, bytes))
        })();
        let (key, security, parent_security, bytes) = match checked {
            Ok(value) => value,
            Err(error) => {
                let mut close = WindowsOriginalCloseAttempt::new();
                file.close_into_attempt(&mut close);
                close.append_result(parent.close_retaining());
                if let Err(original) = close.finish() {
                    let _ = original.retain_and_report();
                }
                return Err(error);
            }
        };
        let result = Self {
            parent: Some(parent),
            file: Some(file),
            path: root.join(name),
            key,
            security,
            parent_security,
            bytes,
        };
        if let Err(error) = result.verify() {
            if let Err(original) = result.close_retaining() {
                let _ = original.retain_and_report();
            }
            return Err(error);
        }
        Ok(result)
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn key(&self) -> FileKey {
        self.key
    }
    /// Descriptive original bytes for hashing, never private-file authority.
    pub fn security_descriptor(&self) -> &[u8] {
        &self.security
    }
    pub fn parent_security_descriptors(&self) -> &[Vec<u8>] {
        &self.parent_security
    }
    pub fn parent_identities(&self) -> Vec<FileKey> {
        self.parent
            .as_ref()
            .expect("source parent retained")
            .identities()
    }
    pub fn verify(&self) -> io::Result<()> {
        let parent = self
            .parent
            .as_ref()
            .ok_or_else(|| invalid("source parent ended"))?;
        let file = self
            .file
            .as_ref()
            .ok_or_else(|| invalid("source file ended"))?;
        parent.verify()?;
        file.verify_single_link()?;
        if file.key()? != self.key
            || !file.matches_path(&self.path)?
            || current_user_file::capture_configuration_source_security(file.reader(), false, true)?
                != self.security
            || parent.configuration_source_security()? != self.parent_security
            || read(file)? != self.bytes
        {
            return Err(invalid("original public configuration input changed"));
        }
        parent.verify()
    }
    pub fn close_retaining(
        mut self,
    ) -> Result<crate::ClosedWindowsOriginalResources, crate::WindowsOriginalResourceCloseFailure>
    {
        let mut close = WindowsOriginalCloseAttempt::new();
        if let Some(file) = self.file.take() {
            file.close_into_attempt(&mut close);
        }
        if let Some(parent) = self.parent.take() {
            close.append_result(parent.close_retaining());
        }
        close.finish()
    }
}
