# Per-domain certificate configuration.
# This file is auto-loaded by Terraform (no -var-file flag needed).
domains = [
  {
    common_name         = "*.isnan.eu"
    hosted_zone_id      = "ZWC66FN0XU6P9"
    acm_regions         = ["us-east-1", "eu-central-1"]
    pem_storage_regions = ["eu-central-1"]
  },
  {
    common_name = "brigitte-le-roux.com"
    # A wildcard does not cover the apex, so both names share one certificate. It serves
    # the apex and every first-level subdomain (cms, edition, ...).
    alternative_names   = ["*.brigitte-le-roux.com"]
    hosted_zone_id      = "Z10238282ED2UHGM8STZA"
    acm_regions         = ["us-east-1", "eu-central-1"]
    pem_storage_regions = []
  },
  {
    common_name         = "cms.brigitte-le-roux.com"
    hosted_zone_id      = "Z10238282ED2UHGM8STZA"
    acm_regions         = ["us-east-1", "eu-central-1"]
    pem_storage_regions = []
  },
]
