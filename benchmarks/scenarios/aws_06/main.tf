resource "aws_vpc" "prod_vpc" {
  cidr_block = "10.10.0.0/16"
}

resource "aws_subnet" "app_sub" {
  vpc_id                  = aws_vpc.prod_vpc.id
  cidr_block              = "10.10.1.0/24"
  map_public_ip_on_launch = false
}

resource "aws_subnet" "db_sub" {
  vpc_id                  = aws_vpc.prod_vpc.id
  cidr_block              = "10.10.2.0/24"
  map_public_ip_on_launch = false
}

resource "aws_security_group" "app_sg" {
  name   = "app_sg"
  vpc_id = aws_vpc.prod_vpc.id
  ingress {
    from_port = 443
    to_port   = 443
    protocol  = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    from_port = 5432
    to_port   = 5432
    protocol  = "tcp"
    cidr_blocks = ["10.10.2.0/24"]
  }
}

resource "aws_security_group" "db_sg" {
  name   = "db_sg"
  vpc_id = aws_vpc.prod_vpc.id
  ingress {
    from_port = 5432
    to_port   = 5432
    protocol  = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port = 5432
    to_port   = 5432
    protocol  = "tcp"
    security_groups = [aws_security_group.app_sg.id]
  }
}
