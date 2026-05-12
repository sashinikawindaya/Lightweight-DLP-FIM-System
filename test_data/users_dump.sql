
-- SQL Dump
CREATE TABLE users (
    id INT PRIMARY KEY,
    username VARCHAR(50),
    password VARCHAR(100),
    email VARCHAR(100),
    nic VARCHAR(12)
);

INSERT INTO users VALUES (1, 'shehani', '1234abcd', 'shehani@example.com', '942345678V');
INSERT INTO users VALUES (2, 'isuru', 'abcd1234', 'isuru@example.com', '952345678V');
