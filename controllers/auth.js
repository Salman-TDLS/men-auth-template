const bcrypt = require('bcrypt')
const User = require('../models/user')

const home = (req, res) => {
    res.render('home.ejs')
}

const showSignUpForm = (req, res) => {
    res.render('auth/sign-up.ejs')
}

const showSignInForm = (req, res) => {
    res.render('auth/sing-in.ejs')
}

const signUp = async (req, res, next) => {
    const { username, password, confirmPassword } = req.body || {}
    if (typeof username !== 'string' || !username.trim() || typeof password !== 'string' || !password) {
        return res.status(400).send('Enter a username and password')
    }

    if (password !== confirmPassword) {
        return res.status(400).send('Password and Confirm Password must match')
    }

    if (Buffer.byteLength(password, 'utf8') > 72) {
        return res.status(400).send('Password must be at most 72 bytes')
    }

    const userInDatabase = await User.findOne({ username })
    if (userInDatabase) {
        return res.send('Username already taken')
    }

    const hashedPassword = await bcrypt.hash(password, 10)
    const newUser = await User.create({ username, password: hashedPassword })

    req.session.user = {
        username: newUser.username,
        _id: newUser._id
    }

    req.session.save((error) => {
        if (error) return next(error)
        res.render('auth/sign-up-success.ejs')
    })
}

const signIn = async (req, res, next) => {
    const { username, password } = req.body || {}
    if (typeof username !== 'string' || !username.trim() || typeof password !== 'string' || !password || Buffer.byteLength(password, 'utf8') > 72) {
        return res.status(401).send('Invalid username or password')
    }

    const userInDatabase = await User.findOne({ username })
    if (!userInDatabase || !(await bcrypt.compare(password, userInDatabase.password))) {
        return res.status(401).send('Invalid username or password')
    }

    req.session.user = {
        username: userInDatabase.username,
        _id: userInDatabase._id
    }

    req.session.save((error) => {
        if (error) return next(error)
        res.redirect('/')
    })
}

const signOut = (req, res, next) => {
    req.session.destroy((error) => {
        if (error) return next(error)
        res.redirect('/')
    })
}

const showDashboard = (req, res) => {
    res.render('dashboard.ejs')
}

module.exports = {
    home,
    showSignUpForm,
    showSignInForm,
    signUp,
    signIn,
    signOut,
    showDashboard,
}