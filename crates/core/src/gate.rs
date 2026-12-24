//! The one place a cluster or an offset is checked before the image is read.
//!
//! Three filesystems read clusters, and each of them grew its own bounds: NTFS
//! validated runs against the volume's cluster count, FAT and exFAT clamped a
//! size field to the clusters the volume has, and every read past the end of the
//! image was caught by `read_at` returning a short read. That works until the
//! next filesystem, or the next read site, forgets one of the three.
//!
//! So reads that name a cluster go through this gate. It refuses a cluster the
//! volume does not have, a run that walks past its end, and a byte range outside
//! the image, with a message that says which of those it was. A caller that
//! still needs its own check has a reason the code states; a caller that has no
//! reason does not get one.
//!
//! The gate is not a sandbox: it validates what a caller asks for, and a caller
//! that never asks the gate can still read the image directly. The point is that
//! every read site in this crate goes through one door, so a filesystem cannot
//! quietly grow a fourth rule.

use crate::error::{Error, Result};
use crate::Volume;

/// Reads bounded by one volume's geometry.
pub struct Gate<'a> {
    img: &'a mut dyn Volume,
    cluster_size: u64,
    /// Clusters the volume has. Cluster numbers run 0..cluster_count; the
    /// filesystems number their own data clusters from 2 on top of that.
    cluster_count: u64,
}

impl<'a> Gate<'a> {
    pub fn new(img: &'a mut dyn Volume, cluster_size: u64, cluster_count: u64) -> Self {
        Self {
            img,
            cluster_size,
            cluster_count,
        }
    }

    pub fn cluster_size(&self) -> u64 {
        self.cluster_size
    }

    pub fn cluster_count(&self) -> u64 {
        self.cluster_count
    }

    pub fn volume_len(&self) -> u64 {
        self.img.len()
    }

    /// Refuse a cluster the volume does not have.
    pub fn check_cluster(&self, lcn: u64) -> Result<()> {
        if lcn >= self.cluster_count {
            return Err(Error::Malformed(format!(
                "cluster {lcn} is past the end of the volume, which has {} clusters",
                self.cluster_count
            )));
        }
        Ok(())
    }

    /// Refuse a run of clusters that walks past the end of the volume.
    pub fn check_run(&self, lcn: u64, clusters: u64) -> Result<()> {
        self.check_cluster(lcn)?;
        let end = lcn.checked_add(clusters).ok_or_else(|| {
            Error::Malformed(format!(
                "a run of {clusters} clusters at {lcn} overflows the cluster space"
            ))
        })?;
        if end > self.cluster_count {
            return Err(Error::Malformed(format!(
                "a run of {clusters} clusters at {lcn} ends at {end}, past the volume's {}",
                self.cluster_count
            )));
        }
        Ok(())
    }

    /// The byte offset of a cluster, refused when the volume does not have it.
    pub fn cluster_offset(&self, lcn: u64) -> Result<u64> {
        self.check_cluster(lcn)?;
        lcn.checked_mul(self.cluster_size).ok_or_else(|| {
            Error::Malformed(format!("cluster {lcn} overflows the byte space"))
        })
    }

    /// Read one cluster.
    pub fn read_cluster(&mut self, lcn: u64) -> Result<Vec<u8>> {
        let offset = self.cluster_offset(lcn)?;
        self.read_at(offset, self.cluster_size as usize)
    }

    /// Read a byte range, refused when it leaves the image.
    pub fn read_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>> {
        let end = offset
            .checked_add(len as u64)
            .ok_or_else(|| Error::Malformed(format!("a read at {offset} of {len} bytes overflows")))?;
        let len_image = self.img.len();
        if end > len_image {
            return Err(Error::Malformed(format!(
                "a read of {len} bytes at {offset} ends at {end}, past the {len_image}-byte image"
            )));
        }
        self.img.read_at(offset, len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Bytes(Vec<u8>);

    impl Volume for Bytes {
        fn path(&self) -> &std::path::Path {
            std::path::Path::new("memory")
        }
        fn len(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>> {
            let start = offset as usize;
            Ok(self.0[start..start + len].to_vec())
        }
    }

    fn gate(bytes: Vec<u8>) -> Gate<'static> {
        // Leaked on purpose: the gate borrows the volume for its lifetime and a
        // test lives as long as the process.
        let volume: &'static mut Bytes = Box::leak(Box::new(Bytes(bytes)));
        Gate::new(volume, 4, 8)
    }

    #[test]
    fn a_cluster_past_the_end_is_refused_before_the_image_is_touched() {
        let g = gate(vec![0u8; 32]);
        let error = g.check_cluster(8).expect_err("cluster 8 of 8 is past the end");
        assert!(format!("{error}").contains("past the end of the volume"));
        assert!(g.check_cluster(7).is_ok(), "the last cluster is inside");
    }

    #[test]
    fn a_run_that_walks_past_the_end_is_refused() {
        let g = gate(vec![0u8; 32]);
        let error = g.check_run(6, 3).expect_err("6..9 leaves an 8-cluster volume");
        assert!(format!("{error}").contains("past the volume's 8"));
        assert!(g.check_run(6, 2).is_ok(), "6..8 is exactly the end");
    }

    #[test]
    fn a_read_past_the_image_is_refused_with_the_numbers() {
        let mut g = gate(vec![0u8; 32]);
        let error = g
            .read_at(30, 8)
            .expect_err("30..38 leaves a 32-byte image");
        assert!(format!("{error}").contains("past the 32-byte image"));
        assert_eq!(g.read_at(28, 4).expect("28..32 is inside").len(), 4);
        assert_eq!(g.read_cluster(0).expect("cluster 0").len(), 4);
    }
}
