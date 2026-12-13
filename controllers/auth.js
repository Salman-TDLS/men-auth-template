const bcrypt = require('bcrypt')
const User = require('../models/user')

let home =(req, res) => {
    res.render('home.ejs')
}

const showSignUpForm = (req, res) => {
    res.render('auth/sign-up.ejs')
}

const signUp = async (req, res) => {
    const userInDatabae = await User.findOne({username: req.body.username})

    if (userInDatabae) {
        return res.send('Username already taken')
    }

    if (req.body.password !== req.body.confirmpassword) {
        return res.send('Password and Confirm Password must match')
    }

    const hashedPassword = bcrypt.hashSync(req.body.password, 10)
    req.body.password = hashedPassword

    await User.create(req.body)
    res.send('Form submitted!')
}

module.exports = {
    home,
    showSignUpForm,
    signUp,
}