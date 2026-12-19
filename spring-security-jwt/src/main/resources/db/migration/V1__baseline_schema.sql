-- Non-destructive baseline schema matching legacy Hibernate ddl-auto: update layout.
CREATE SEQUENCE IF NOT EXISTS app_user_seq START WITH 1 INCREMENT BY 50;
CREATE SEQUENCE IF NOT EXISTS token_seq START WITH 1 INCREMENT BY 50;

CREATE TABLE IF NOT EXISTS app_user (
    id INTEGER NOT NULL DEFAULT nextval('app_user_seq'),
    username VARCHAR(255),
    password VARCHAR(255),
    role VARCHAR(255),
    CONSTRAINT pk_app_user PRIMARY KEY (id)
);

CREATE TABLE IF NOT EXISTS token (
    id BIGINT NOT NULL DEFAULT nextval('token_seq'),
    token VARCHAR(255),
    expired BOOLEAN NOT NULL DEFAULT FALSE,
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    token_type VARCHAR(255),
    app_user_id INTEGER,
    CONSTRAINT pk_token PRIMARY KEY (id),
    CONSTRAINT fk_token_app_user FOREIGN KEY (app_user_id) REFERENCES app_user (id)
);
