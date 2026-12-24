/// An error that can be thrown when converting to [`NtTime`]
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum NtTimeError {
    Negative,
    Overflow,
}

/// A type that represents a Windows file time and is used in the 7z archive format.
///
/// Can easily be converted to and from [`std::time::SystemTime`].
///
/// The feature flag `nt-time` implements conversions for [`nt_time::FileTime`].
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct NtTime(pub(crate) u64);

impl Default for NtTime {
    fn default() -> Self {
        Self::NT_TIME_EPOCH
    }
}

impl NtTime {
    const FILE_TIMES_PER_SEC: u64 = 10_000_000;

    /// The [`NtTime`] of the Unix epoch (1970-01-01).
    pub const UNIX_EPOCH: NtTime = NtTime::new(134774 * 86400 * Self::FILE_TIMES_PER_SEC);

    /// The epoch of the [`NtTime`] (1601-01-01).
    pub const NT_TIME_EPOCH: NtTime = NtTime::new(0);

    /// Creates a new [`NtTime`] with the given file time.
    #[must_use]
    #[inline]
    pub const fn new(ft: u64) -> Self {
        Self(ft)
    }

    /// Returns the current system time as an [`NtTime`].
    #[must_use]
    #[inline]
    pub fn now() -> Self {
        use std::time::SystemTime;

        SystemTime::now()
            .try_into()
            .expect("the current date and time is not a valid NtTime")
    }

    fn sub(self, rhs: Self) -> std::time::Duration {
        let duration = self.0 - rhs.0;
        std::time::Duration::new(
            duration / Self::FILE_TIMES_PER_SEC,
            u32::try_from((duration % Self::FILE_TIMES_PER_SEC) * 100)
                .expect("the number of nanoseconds is not a valid `u32`"),
        )
    }
}

impl From<u64> for NtTime {
    /// Converts the file time to a [`NtTime`].
    #[inline]
    fn from(file_time: u64) -> Self {
        Self::new(file_time)
    }
}

impl From<NtTime> for u64 {
    /// Converts the [`NtTime`] into a file time.
    #[inline]
    fn from(nt_time: NtTime) -> Self {
        nt_time.0
    }
}

impl TryFrom<i64> for NtTime {
    type Error = NtTimeError;

    /// Converts the file time to a [`NtTime`].
    #[inline]
    fn try_from(file_time: i64) -> Result<Self, Self::Error> {
        file_time
            .try_into()
            .map_err(|_| NtTimeError::Negative)
            .map(Self::new)
    }
}

impl From<NtTime> for std::time::SystemTime {
    /// Converts a [`NtTime`] to a [`SystemTime`](std::time::SystemTime).
    ///
    /// # Panics
    ///
    /// Panics when the platform's `SystemTime` cannot hold the time: on
    /// Windows, a file time of 2^63 or more, or on some WASI toolchains,
    /// a time before 1970.
    #[inline]
    fn from(file_time: NtTime) -> Self {
        file_time
            .checked_system_time()
            .expect("the file time exceeds the range of `SystemTime`")
    }
}

impl NtTime {
    /// Converts the file time to a [`SystemTime`](std::time::SystemTime), or
    /// `None` when the platform's `SystemTime` cannot hold it.
    pub(crate) fn checked_system_time(self) -> Option<std::time::SystemTime> {
        let epoch = std::time::UNIX_EPOCH;
        if self >= Self::UNIX_EPOCH {
            epoch.checked_add(self.sub(Self::UNIX_EPOCH))
        } else {
            epoch.checked_sub(Self::UNIX_EPOCH.sub(self))
        }
    }
}

impl TryFrom<std::time::SystemTime> for NtTime {
    type Error = NtTimeError;

    /// Converts a [`SystemTime`](std::time::SystemTime) to a `FileTime`.
    #[inline]
    fn try_from(st: std::time::SystemTime) -> Result<Self, Self::Error> {
        use std::time::SystemTime;

        // Some WASI implementations cannot represent 1601 as a SystemTime.
        // Apply the offset before rounding down to whole 100 ns ticks.
        let offset = Self::UNIX_EPOCH.sub(Self::NT_TIME_EPOCH);
        let elapsed = match st.duration_since(SystemTime::UNIX_EPOCH) {
            Ok(after) => offset.checked_add(after).ok_or(NtTimeError::Overflow)?,
            Err(before) => offset
                .checked_sub(before.duration())
                .ok_or(NtTimeError::Negative)?,
        };
        let file_time =
            u64::try_from(elapsed.as_nanos() / 100).map_err(|_| NtTimeError::Overflow)?;

        Ok(Self::new(file_time))
    }
}

#[cfg(feature = "nt-time")]
impl From<NtTime> for nt_time::FileTime {
    fn from(value: NtTime) -> Self {
        Self::new(value.0)
    }
}

#[cfg(feature = "nt-time")]
impl From<nt_time::FileTime> for NtTime {
    fn from(value: nt_time::FileTime) -> Self {
        Self::new(value.to_raw())
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;

    #[test]
    fn file_time_round_trips_at_platform_boundaries() {
        const UNIX_TICKS: u64 = 116_444_736_000_000_000;
        assert_eq!(NtTime::UNIX_EPOCH, NtTime::new(UNIX_TICKS));
        for (ticks, expected) in [
            (
                0,
                UNIX_EPOCH.checked_sub(Duration::from_secs(11_644_473_600)),
            ),
            (
                UNIX_TICKS - 1,
                UNIX_EPOCH.checked_sub(Duration::from_nanos(100)),
            ),
            (UNIX_TICKS, Some(UNIX_EPOCH)),
            (
                UNIX_TICKS + 10_000_005,
                Some(UNIX_EPOCH + Duration::new(1, 500)),
            ),
        ] {
            let file_time = NtTime::new(ticks);
            assert_eq!(file_time.checked_system_time(), expected);
            if let Some(time) = expected {
                assert_eq!(NtTime::try_from(time), Ok(file_time));
            }
        }
    }

    #[test]
    fn conversion_floors_subticks_and_rejects_out_of_range_times() {
        if let Some(before) = UNIX_EPOCH.checked_sub(Duration::from_nanos(1))
            && before < UNIX_EPOCH
        {
            assert_eq!(
                NtTime::try_from(before),
                Ok(NtTime::new(NtTime::UNIX_EPOCH.0 - 1))
            );
        }
        if let Some(early) = UNIX_EPOCH.checked_sub(Duration::from_secs(11_644_473_601)) {
            assert_eq!(NtTime::try_from(early), Err(NtTimeError::Negative));
        }
        if let Some(last) = NtTime::new(u64::MAX).checked_system_time() {
            assert_eq!(NtTime::try_from(last), Ok(NtTime::new(u64::MAX)));
            if let Some(late) = last.checked_add(Duration::from_nanos(100)) {
                assert_eq!(NtTime::try_from(late), Err(NtTimeError::Overflow));
            }
        }
    }
}
