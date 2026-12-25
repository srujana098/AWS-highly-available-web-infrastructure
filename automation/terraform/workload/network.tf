# Isolated two-AZ network. No NAT gateway or public task IPs.
locals {
  network_zones = {
    a = { az = "us-east-1a", public = "10.20.1.0/24", private = "10.20.11.0/24" }
    b = { az = "us-east-1b", public = "10.20.2.0/24", private = "10.20.12.0/24" }
  }
}

resource "aws_vpc" "app" {
  cidr_block           = "10.20.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = "project1-container-vpc" }
}

resource "aws_subnet" "public" {
  for_each                = local.network_zones
  vpc_id                  = aws_vpc.app.id
  availability_zone       = each.value.az
  cidr_block              = each.value.public
  map_public_ip_on_launch = false
  tags                    = { Name = "project1-public-${each.key}" }
}

resource "aws_subnet" "private" {
  for_each                = local.network_zones
  vpc_id                  = aws_vpc.app.id
  availability_zone       = each.value.az
  cidr_block              = each.value.private
  map_public_ip_on_launch = false
  tags                    = { Name = "project1-private-${each.key}" }
}

resource "aws_internet_gateway" "app" {
  vpc_id = aws_vpc.app.id
  tags   = { Name = "project1-igw" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.app.id
  tags   = { Name = "project1-public-routes" }
}

resource "aws_route" "public_internet" {
  route_table_id         = aws_route_table.public.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.app.id
}

resource "aws_route_table" "private" {
  for_each = local.network_zones
  vpc_id   = aws_vpc.app.id
  tags     = { Name = "project1-private-routes-${each.key}" }
}

resource "aws_route_table_association" "public" {
  for_each       = aws_subnet.public
  subnet_id      = each.value.id
  route_table_id = aws_route_table.public.id
}

resource "aws_route_table_association" "private" {
  for_each       = aws_subnet.private
  subnet_id      = each.value.id
  route_table_id = aws_route_table.private[each.key].id
}

resource "aws_default_security_group" "app" {
  vpc_id = aws_vpc.app.id
  tags   = { Name = "project1-restricted-default" }
}
