from flask import Flask, render_template, url_for, redirect, flash
from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin, login_user, LoginManager, login_required, logout_user, current_user
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import InputRequired, Length, ValidationError, DataRequired
from flask_bcrypt import Bcrypt

app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///database.sqlite3'
app.config['SECRET_KEY'] = 'metodosageis'

bcrypt = Bcrypt(app)
db = SQLAlchemy(app)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    usuario = db.Column(db.String(20), nullable=False, unique=True)
    senha = db.Column(db.String(60), nullable=False)

class ResgistroFormulario(FlaskForm):
    usuario = StringField(validators=[InputRequired(), Length(
        min=4, max=20)], render_kw={"placeholder": "Usuario"})

    senha = PasswordField(validators=[DataRequired(), Length(
        min=4, max=20)], render_kw={"placeholder": "Senha"})

    enviar = SubmitField("Registrar")

    def validate_usuario(self, usuario):
        usuario_ja_existe = User.query.filter_by(
            usuario=usuario.data).first()

        if usuario_ja_existe:
            raise ValidationError(
                "Usuario já existe"
            )

class LoginFormulario(FlaskForm):
    usuario = StringField(validators=[InputRequired(), Length(
        min=4, max=20)], render_kw={"placeholder": "Usuario"})

    senha = PasswordField(validators=[InputRequired(), Length(
        min=4, max=20)], render_kw={"placeholder": "Senha"})

    enviar = SubmitField("Login")

@app.route("/", methods=['GET', 'POST'])
def home():
    return redirect(url_for('login'))

@app.route("/login", methods=['GET', 'POST'])
def login():
    form = LoginFormulario()
    if form.validate_on_submit():
        user = User.query.filter_by(usuario=form.usuario.data).first()
        if user and bcrypt.check_password_hash(user.senha, form.senha.data):
            login_user(user)
            return redirect(url_for("dashboard"))
        else:
            flash('Login falhou. Verifique o usuario e a senha.', 'danger')
    return render_template('login.html', form=form)

@app.route("/dashboard", methods=['GET', 'POST'])
@login_required
def dashboard():
    return render_template("dashboard.html")

@app.route("/signin", methods=['GET', 'POST'])
def signin():
    form = ResgistroFormulario()
    if form.validate_on_submit():
        senha_criptografada = bcrypt.generate_password_hash(form.senha.data).decode('utf-8')
        novo_usuario = User(usuario=form.usuario.data, senha=senha_criptografada)
        db.session.add(novo_usuario)
        db.session.commit()
        flash('Registro bem-sucedido. Você já pode fazer login.', 'success')
        return redirect(url_for('login'))
    return render_template("signin.html", form=form)

@app.route("/logout", methods=['GET', 'POST'])
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))

if __name__ == '__main__':
    app.run(debug=True)
