// SPDX-License-Identifier: AGPL-3.0-only
use super::{ApiResult, Json, Payload, Service, body, distribution::guide, m};
use m::{AddressChange, AddressInput, AddressPlan};

async fn validate(s: &Service, t: &AddressInput) -> ApiResult<()> {
    let repo = t.repo.clone();
    let mut config = s
        .query(move |db| db.distribution(&repo))
        .await?
        .ok_or(m::Error::NotFound)?
        .config;
    config.host.clone_from(&t.host);
    config.prefix.clone_from(&t.prefix);
    guide::validate_publication(&config)
}

pub(super) async fn preview(
    s: Service,
    input: Payload<AddressInput>,
) -> ApiResult<Json<AddressPlan>> {
    let t = body(input)?;
    validate(&s, &t).await?;
    s.query(move |db| db.preview_address(&t)).await.map(Json)
}

pub(super) async fn change(
    s: Service,
    input: Payload<AddressChange>,
) -> ApiResult<Json<AddressPlan>> {
    let c = body(input)?;
    validate(&s, &c.target).await?;
    s.query(move |db| db.change_address(&c)).await.map(Json)
}
