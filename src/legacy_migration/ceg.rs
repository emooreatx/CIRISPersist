//! The new store. The tables of an agent 2.8 (`graph_nodes`, `graph_edges`) stood in the same SQLite file, and this store never has any. So the answer is
//! SQLite's for a file without them: done, with nothing read.
use super::{Error, LegacyMigrationOptions, LegacyMigrationService, LegacyMigrationStats};
use crate::store::ceg::CegBackend;

impl LegacyMigrationService for CegBackend {
    async fn run_legacy_graph_migration(
        &self,
        options: LegacyMigrationOptions,
    ) -> Result<LegacyMigrationStats, Error> {
        if options.legacy_schema != "public" {
            return Err(Error::InvalidArgument(format!(
                "this store has no schema namespace; legacy_schema must be \"public\" (got {:?})",
                options.legacy_schema
            )));
        }
        Ok(LegacyMigrationStats::empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn nothing_is_read_and_a_schema_is_refused() {
        let store = CegBackend::open_in_memory().await.unwrap();
        let mut options = LegacyMigrationOptions::default();
        let all = store.run_legacy_graph_migration(options.clone()).await;
        let none = format!("{:?}", LegacyMigrationStats::empty());
        assert_eq!(format!("{:?}", all.unwrap()), none);
        options.legacy_schema = "other".into();
        let refused = store.run_legacy_graph_migration(options).await;
        assert!(matches!(refused, Err(Error::InvalidArgument(_))));
    }
}
