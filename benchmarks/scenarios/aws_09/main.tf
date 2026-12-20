resource "aws_vpc" "data_vpc" {
  cidr_block = "10.40.0.0/16"
}

resource "aws_subnet" "public_sub" {
  vpc_id                  = aws_vpc.data_vpc.id
  cidr_block              = "10.40.1.0/24"
  map_public_ip_on_launch = true
}

resource "aws_subnet" "db_private_sub" {
  vpc_id                  = aws_vpc.data_vpc.id
  cidr_block              = "10.40.2.0/24"
  map_public_ip_on_launch = true
}

resource "aws_route_table" "public_rt" {
  vpc_id = aws_vpc.data_vpc.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = "igw-prod"
  }
}

resource "aws_route_table_association" "public_rt_assoc_0" {
  subnet_id      = aws_subnet.public_sub.id
  route_table_id = aws_route_table.public_rt.id
}

resource "aws_route_table_association" "public_rt_assoc_1" {
  subnet_id      = aws_subnet.db_private_sub.id
  route_table_id = aws_route_table.public_rt.id
}

resource "aws_security_group" "api_sg" {
  name   = "api_sg"
  vpc_id = aws_vpc.data_vpc.id
  ingress {
    from_port = 443
    to_port   = 443
    protocol  = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
