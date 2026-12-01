output "server_id" {
  value = aws_transfer_server.sftp.id
}

output "endpoint" {
  description = "SFTP hostname."
  value       = aws_transfer_server.sftp.endpoint
}

output "host_key_fingerprint" {
  description = "Server host key fingerprint from the AWS API - the out-of-band source for `keyrot hostkey accept`."
  value       = aws_transfer_server.sftp.host_key_fingerprint
}

output "user_name" {
  value = aws_transfer_user.svc.user_name
}

output "bucket" {
  value = aws_s3_bucket.sftp.id
}

output "keyrot_inventory_snippet" {
  description = "Paste under `endpoints:` in an inventory file."
  value       = <<-YAML
    - name: aws-transfer
      host: ${aws_transfer_server.sftp.endpoint}
      port: 22
      account: ${aws_transfer_user.svc.user_name}
      vendor: AWS Transfer Family (${var.region})
      contact: platform-team
      backend: aws-transfer
      aws_transfer:
        region: ${var.region}
        server_id: ${aws_transfer_server.sftp.id}
  YAML
}
