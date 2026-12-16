//! Links from a provider identity (issuer and subject) to one local user.
use sqlx::SqlitePool;

use crate::domain::user_id::UserId;

pub(crate) async fn find_user(
    pool: &SqlitePool,
    issuer: &str,
    subject: &str,
) -> Result<Option<UserId>, sqlx::Error> {
    let user_id: Option<String> =
        sqlx::query_scalar("SELECT user_id FROM oidc_identities WHERE issuer = ? AND subject = ?")
            .bind(issuer)
            .bind(subject)
            .fetch_optional(pool)
            .await?;
    Ok(user_id.map(UserId::from))
}

/// Whether the user is already linked to another identity at this issuer.
pub(crate) async fn has_other_identity(
    pool: &SqlitePool,
    issuer: &str,
    subject: &str,
    user_id: &UserId,
) -> Result<bool, sqlx::Error> {
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM oidc_identities WHERE issuer = ? AND user_id = ? AND subject != ?",
    )
    .bind(issuer)
    .bind(user_id)
    .bind(subject)
    .fetch_one(pool)
    .await?;
    Ok(count > 0)
}

/// Link the identity unless it already is. Returns the user it is linked to,
/// which is another user's when a concurrent sign-in linked it first.
pub(crate) async fn link(
    pool: &SqlitePool,
    issuer: &str,
    subject: &str,
    user_id: &UserId,
) -> Result<UserId, sqlx::Error> {
    sqlx::query(
        "INSERT OR IGNORE INTO oidc_identities (issuer, subject, user_id, created_at) VALUES (?, ?, ?, ?)",
    )
    .bind(issuer)
    .bind(subject)
    .bind(user_id)
    .bind(chrono::Utc::now())
    .execute(pool)
    .await?;
    Ok(find_user(pool, issuer, subject)
        .await?
        .unwrap_or_else(|| user_id.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{auth::UserAuthorizationService, persistence::MIGRATOR};

    #[tokio::test]
    async fn identities_link_once_and_follow_their_user() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        MIGRATOR.run(&pool).await.unwrap();
        let users = UserAuthorizationService::new(pool.clone());
        let alice = users.create_user("alice", &"pw".into()).await.unwrap();
        let bob = users.create_user("bob", &"pw".into()).await.unwrap();

        assert_eq!(find_user(&pool, "iss", "a").await.unwrap(), None);
        assert_eq!(link(&pool, "iss", "a", &alice.id).await.unwrap(), alice.id);
        // A second link of the same identity keeps the first user.
        assert_eq!(link(&pool, "iss", "a", &bob.id).await.unwrap(), alice.id);
        assert!(has_other_identity(&pool, "iss", "b", &alice.id)
            .await
            .unwrap());
        assert!(!has_other_identity(&pool, "iss", "a", &alice.id)
            .await
            .unwrap());
        assert!(!has_other_identity(&pool, "other", "b", &alice.id)
            .await
            .unwrap());

        users.delete_user(&alice.id).await.unwrap();
        assert_eq!(find_user(&pool, "iss", "a").await.unwrap(), None);
    }
}
