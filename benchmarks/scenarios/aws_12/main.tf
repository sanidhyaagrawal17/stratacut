resource "aws_vpc" "safe_vpc" {
  cidr_block = "10.50.0.0/16"
}

resource "aws_subnet" "safe_db_sub" {
  vpc_id                  = aws_vpc.safe_vpc.id
  cidr_block              = "10.50.2.0/24"
  map_public_ip_on_launch = false
}

resource "aws_route_table" "safe_private_rt" {
  vpc_id = aws_vpc.safe_vpc.id
  route {
    cidr_block = "10.50.0.0/16"
    nat_gateway_id = "nat-private"
  }
}

resource "aws_route_table_association" "safe_private_rt_assoc_0" {
  subnet_id      = aws_subnet.safe_db_sub.id
  route_table_id = aws_route_table.safe_private_rt.id
}

resource "aws_security_group" "safe_app_sg" {
  name   = "safe_app_sg"
  vpc_id = aws_vpc.safe_vpc.id
  ingress {
    from_port = 443
    to_port   = 443
    protocol  = "tcp"
    cidr_blocks = ["10.50.1.0/24"]
  }
}

resource "aws_security_group" "safe_db_sg" {
  name   = "safe_db_sg"
  vpc_id = aws_vpc.safe_vpc.id
  ingress {
    from_port = 5432
    to_port   = 5432
    protocol  = "tcp"
    security_groups = [aws_security_group.safe_app_sg.id]
  }
}
