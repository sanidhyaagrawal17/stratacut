resource "aws_vpc" "corp_vpc" {
  cidr_block = "10.20.0.0/16"
}

resource "aws_security_group" "web_sg" {
  name   = "web_sg"
  vpc_id = aws_vpc.corp_vpc.id
  ingress {
    from_port = 443
    to_port   = 443
    protocol  = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "admin_sg" {
  name   = "admin_sg"
  vpc_id = aws_vpc.corp_vpc.id
  ingress {
    from_port = 22
    to_port   = 22
    protocol  = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port = 8443
    to_port   = 8443
    protocol  = "tcp"
    security_groups = [aws_security_group.web_sg.id]
  }
}
