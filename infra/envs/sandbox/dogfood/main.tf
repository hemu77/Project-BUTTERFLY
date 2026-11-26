provider "aws" {
  region = "us-east-1"

  default_tags {
    tags = var.common_tags
  }
}

# Applied once by an administrator, outside Butterfly: the log must exist before the first gated
# change, and the bucket is Butterfly's own resource (no minted key may touch it).
module "dogfood_log" {
  source = "../../../modules/dogfood_log"

  account_id            = var.workload_account_id
  writer_principal_arns = var.minter_writer_arns
  reader_principal_arns = var.reader_principal_arns
}
