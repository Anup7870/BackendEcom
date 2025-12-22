import mongoose from "mongoose";
import jwt from "jsonwebtoken";
const userSchema = new mongoose.Schema(
  {
    name: {
      type: String,
      required: true,
      trim: true,
    },
    email: {
      type: String,
      required: true,
      unique: true,
      lowercase: true,
      trim: true,
    },
    password: {
      type: String,
      require: true,
      minlength: 6,
      maxlength: 12,
    },
    admin: {
      type: Boolean,
      default: false,
    },
    isLoggedIn: {
      type: Boolean,
      default: false,
    },
  },
  { timestamps: true }
);

// hash the password before saving the user
userSchema.pre("save", async (next) => {
  const user = this;
  if (!user.isModified("password")) {
    return next();
  }
  user.password = await bcrypt.hash(user.password, 10);
  next();
});

// compare the passsword
userSchema.methods.comparePassword = async function (rowPassword) {
  const user = this;
  const isMatch = await bcrypt.compare(rowPassword, user.password);
  return isMatch;
};

// token genreation
userSchema.methods.generateToken = async function () {
  const user = this;
  const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET, {
    expiresIn: "1h",
  });
  return token;
};

// verify token
userSchema.methods.verifyToken = async function (token) {
  const user = this;
  try {
    const decode = jwt.verify(token, process.env.JWT_SECRET);
    if (decode.id == user._id) {
      return true;
    }
  } catch (error) {
    return false;
  }
};

// setting cookie

export const user = mongoose.model("User", userSchema);
