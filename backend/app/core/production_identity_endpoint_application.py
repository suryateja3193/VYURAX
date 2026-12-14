"""Scoped, controlled layer integration using the shared evidence contract."""
from backend.app.core.production_layer_integration import GROUPS, review_group


def review_identity_endpoint_application(rows,reports,trusted_keys,now_epoch):
    return review_group(GROUPS[1],rows,reports,trusted_keys,now_epoch)
