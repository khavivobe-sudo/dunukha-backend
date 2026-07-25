const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const helmet = require('helmet');
require('dotenv').config();

const app = express();

// ============ MIDDLEWARE ============
app.use(helmet());
app.use(cors());
app.use(express.json({ limit: '50mb' }));

// ============ MODELS ============
const UserSchema = new mongoose.Schema({
    username: { type: String, required: true, unique: true, trim: true, minlength: 3, maxlength: 30 },
    email: { type: String, required: true, unique: true, lowercase: true },
    password: { type: String, required: true, minlength: 6, select: false },
    fullName: { type: String, required: true, maxlength: 50 },
    bio: { type: String, maxlength: 150, default: '' },
    avatar: { type: String, default: 'https://res.cloudinary.com/default-avatar.png' },
    isPrivate: { type: Boolean, default: false },
    isVerified: { type: Boolean, default: false },
    isActive: { type: Boolean, default: true },
    followersCount: { type: Number, default: 0 },
    followingCount: { type: Number, default: 0 },
    postsCount: { type: Number, default: 0 },
    createdAt: { type: Date, default: Date.now }
});

const PostSchema = new mongoose.Schema({
    user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    content: { type: String, maxlength: 2200, default: '' },
    media: [{ url: String, publicId: String, type: String }],
    likesCount: { type: Number, default: 0 },
    commentsCount: { type: Number, default: 0 },
    tags: [String],
    location: String,
    createdAt: { type: Date, default: Date.now }
});

const FollowSchema = new mongoose.Schema({
    follower: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    following: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    status: { type: String, enum: ['pending', 'accepted'], default: 'pending' },
    createdAt: { type: Date, default: Date.now }
});

const LikeSchema = new mongoose.Schema({
    user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    post: { type: mongoose.Schema.Types.ObjectId, ref: 'Post' },
    createdAt: { type: Date, default: Date.now }
});

const CommentSchema = new mongoose.Schema({
    user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    post: { type: mongoose.Schema.Types.ObjectId, ref: 'Post', required: true },
    content: { type: String, required: true, maxlength: 500 },
    likesCount: { type: Number, default: 0 },
    createdAt: { type: Date, default: Date.now }
});

const User = mongoose.model('User', UserSchema);
const Post = mongoose.model('Post', PostSchema);
const Follow = mongoose.model('Follow', FollowSchema);
const Like = mongoose.model('Like', LikeSchema);
const Comment = mongoose.model('Comment', CommentSchema);

// ============ MIDDLEWARE AUTH ============
const protect = async (req, res, next) => {
    try {
        const token = req.headers.authorization?.split(' ')[1];
        if (!token) {
            return res.status(401).json({ success: false, message: 'Vui lòng đăng nhập' });
        }
        const decoded = jwt.verify(token, process.env.JWT_ACCESS_SECRET);
        const user = await User.findById(decoded.id).select('-password');
        if (!user) {
            return res.status(401).json({ success: false, message: 'User không tồn tại' });
        }
        req.user = user;
        next();
    } catch (error) {
        return res.status(401).json({ success: false, message: 'Token không hợp lệ' });
    }
};

// ============ ROUTES ============

// 1. ĐĂNG KÝ
app.post('/api/auth/register', async (req, res) => {
    try {
        const { username, email, password, fullName } = req.body;

        const existing = await User.findOne({ $or: [{ username }, { email }] });
        if (existing) {
            return res.status(409).json({ success: false, message: 'Username hoặc email đã tồn tại' });
        }

        const hashedPassword = await bcrypt.hash(password, 12);
        const user = await User.create({
            username,
            email,
            password: hashedPassword,
            fullName
        });

        const token = jwt.sign(
            { id: user._id, username: user.username, email: user.email },
            process.env.JWT_ACCESS_SECRET,
            { expiresIn: process.env.JWT_ACCESS_EXPIRES || '15m' }
        );

        res.status(201).json({
            success: true,
            message: 'Đăng ký thành công!',
            data: {
                user: {
                    id: user._id,
                    username: user.username,
                    email: user.email,
                    fullName: user.fullName,
                    avatar: user.avatar
                },
                token
            }
        });

    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// 2. ĐĂNG NHẬP
app.post('/api/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        const user = await User.findOne({ email }).select('+password');
        if (!user) {
            return res.status(401).json({ success: false, message: 'Email hoặc mật khẩu không đúng' });
        }

        const isValid = await bcrypt.compare(password, user.password);
        if (!isValid) {
            return res.status(401).json({ success: false, message: 'Email hoặc mật khẩu không đúng' });
        }

        const token = jwt.sign(
            { id: user._id, username: user.username, email: user.email },
            process.env.JWT_ACCESS_SECRET,
            { expiresIn: process.env.JWT_ACCESS_EXPIRES || '15m' }
        );

        res.json({
            success: true,
            message: 'Đăng nhập thành công!',
            data: {
                user: {
                    id: user._id,
                    username: user.username,
                    email: user.email,
                    fullName: user.fullName,
                    avatar: user.avatar,
                    bio: user.bio,
                    isVerified: user.isVerified
                },
                token
            }
        });

    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// 3. LẤY THÔNG TIN USER HIỆN TẠI
app.get('/api/users/me', protect, async (req, res) => {
    res.json({
        success: true,
        data: req.user
    });
});

// 4. LẤY THÔNG TIN USER THEO USERNAME
app.get('/api/users/:username', protect, async (req, res) => {
    try {
        const user = await User.findOne({ username: req.params.username });
        if (!user) {
            return res.status(404).json({ success: false, message: 'Không tìm thấy người dùng' });
        }
        res.json({ success: true, data: user });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// 5. ĐĂNG BÀI VIẾT
app.post('/api/posts', protect, async (req, res) => {
    try {
        const { content, media, tags, location } = req.body;

        const post = await Post.create({
            user: req.user._id,
            content,
            media: media || [],
            tags: tags || [],
            location: location || ''
        });

        await User.findByIdAndUpdate(req.user._id, { $inc: { postsCount: 1 } });

        await post.populate('user', 'username fullName avatar');

        res.status(201).json({
            success: true,
            message: 'Đăng bài thành công!',
            data: post
        });

    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// 6. LẤY FEED BÀI VIẾT
app.get('/api/posts/feed', protect, async (req, res) => {
    try {
        const page = parseInt(req.query.page) || 1;
        const limit = parseInt(req.query.limit) || 20;
        const skip = (page - 1) * limit;

        const following = await Follow.find({ 
            follower: req.user._id, 
            status: 'accepted' 
        }).select('following');

        const followingIds = following.map(f => f.following);
        followingIds.push(req.user._id);

        const posts = await Post.find({ user: { $in: followingIds } })
            .populate('user', 'username fullName avatar isVerified')
            .sort({ createdAt: -1 })
            .skip(skip)
            .limit(limit);

        const total = await Post.countDocuments({ user: { $in: followingIds } });

        res.json({
            success: true,
            data: posts,
            pagination: {
                page,
                limit,
                total,
                totalPages: Math.ceil(total / limit)
            }
        });

    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// 7. LẤY BÀI VIẾT THEO USER
app.get('/api/posts/user/:userId', protect, async (req, res) => {
    try {
        const page = parseInt(req.query.page) || 1;
        const limit = parseInt(req.query.limit) || 20;
        const skip = (page - 1) * limit;

        const posts = await Post.find({ user: req.params.userId })
            .populate('user', 'username fullName avatar isVerified')
            .sort({ createdAt: -1 })
            .skip(skip)
            .limit(limit);

        const total = await Post.countDocuments({ user: req.params.userId });

        res.json({
            success: true,
            data: posts,
            pagination: {
                page,
                limit,
                total,
                totalPages: Math.ceil(total / limit)
            }
        });

    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// 8. LIKE BÀI VIẾT
app.post('/api/posts/:postId/like', protect, async (req, res) => {
    try {
        const post = await Post.findById(req.params.postId);
        if (!post) {
            return res.status(404).json({ success: false, message: 'Không tìm thấy bài viết' });
        }

        const existingLike = await Like.findOne({ user: req.user._id, post: post._id });

        if (existingLike) {
            await Like.deleteOne({ _id: existingLike._id });
            await Post.findByIdAndUpdate(post._id, { $inc: { likesCount: -1 } });
            
            return res.json({
                success: true,
                message: 'Đã bỏ thích',
                data: { liked: false, likesCount: post.likesCount - 1 }
            });
        } else {
            await Like.create({ user: req.user._id, post: post._id });
            await Post.findByIdAndUpdate(post._id, { $inc: { likesCount: 1 } });

            return res.json({
                success: true,
                message: 'Đã thích',
                data: { liked: true, likesCount: post.likesCount + 1 }
            });
        }

    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// 9. BÌNH LUẬN BÀI VIẾT
app.post('/api/posts/:postId/comments', protect, async (req, res) => {
    try {
        const { content } = req.body;
        const post = await Post.findById(req.params.postId);

        if (!post) {
            return res.status(404).json({ success: false, message: 'Không tìm thấy bài viết' });
        }

        const comment = await Comment.create({
            user: req.user._id,
            post: post._id,
            content
        });

        await Post.findByIdAndUpdate(post._id, { $inc: { commentsCount: 1 } });
        await comment.populate('user', 'username fullName avatar');

        res.status(201).json({
            success: true,
            message: 'Bình luận thành công!',
            data: comment
        });

    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// 10. LẤY BÌNH LUẬN CỦA BÀI VIẾT
app.get('/api/posts/:postId/comments', protect, async (req, res) => {
    try {
        const page = parseInt(req.query.page) || 1;
        const limit = parseInt(req.query.limit) || 20;
        const skip = (page - 1) * limit;

        const comments = await Comment.find({ post: req.params.postId })
            .populate('user', 'username fullName avatar isVerified')
            .sort({ createdAt: -1 })
            .skip(skip)
            .limit(limit);

        const total = await Comment.countDocuments({ post: req.params.postId });

        res.json({
            success: true,
            data: comments,
            pagination: {
                page,
                limit,
                total,
                totalPages: Math.ceil(total / limit)
            }
        });

    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// 11. FOLLOW USER
app.post('/api/follow/:userId', protect, async (req, res) => {
    try {
        const targetUser = await User.findById(req.params.userId);
        if (!targetUser) {
            return res.status(404).json({ success: false, message: 'Không tìm thấy người dùng' });
        }

        if (targetUser._id.toString() === req.user._id.toString()) {
            return res.status(400).json({ success: false, message: 'Không thể follow chính mình' });
        }

        const existingFollow = await Follow.findOne({
            follower: req.user._id,
            following: targetUser._id
        });

        if (existingFollow) {
            await Follow.deleteOne({ _id: existingFollow._id });
            await User.findByIdAndUpdate(req.user._id, { $inc: { followingCount: -1 } });
            await User.findByIdAndUpdate(targetUser._id, { $inc: { followersCount: -1 } });

            return res.json({
                success: true,
                message: 'Đã bỏ theo dõi',
                data: { following: false }
            });
        } else {
            await Follow.create({
                follower: req.user._id,
                following: targetUser._id,
                status: targetUser.isPrivate ? 'pending' : 'accepted'
            });

            await User.findByIdAndUpdate(req.user._id, { $inc: { followingCount: 1 } });
            await User.findByIdAndUpdate(targetUser._id, { $inc: { followersCount: 1 } });

            return res.json({
                success: true,
                message: targetUser.isPrivate ? 'Đã gửi yêu cầu theo dõi' : 'Đã theo dõi thành công',
                data: { following: true, pending: targetUser.isPrivate }
            });
        }

    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// 12. KIỂM TRA FOLLOW
app.get('/api/follow/check/:userId', protect, async (req, res) => {
    try {
        const follow = await Follow.findOne({
            follower: req.user._id,
            following: req.params.userId
        });

        res.json({
            success: true,
            data: {
                isFollowing: !!follow,
                status: follow?.status || null
            }
        });

    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// 13. DANH SÁCH FOLLOWERS
app.get('/api/follow/followers/:userId', protect, async (req, res) => {
    try {
        const page = parseInt(req.query.page) || 1;
        const limit = parseInt(req.query.limit) || 20;
        const skip = (page - 1) * limit;

        const followers = await Follow.find({ 
            following: req.params.userId, 
            status: 'accepted' 
        })
            .populate('follower', 'username fullName avatar isVerified')
            .skip(skip)
            .limit(limit);

        const total = await Follow.countDocuments({ 
            following: req.params.userId, 
            status: 'accepted' 
        });

        res.json({
            success: true,
            data: followers.map(f => f.follower),
            pagination: {
                page,
                limit,
                total,
                totalPages: Math.ceil(total / limit)
            }
        });

    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// 14. DANH SÁCH FOLLOWING
app.get('/api/follow/following/:userId', protect, async (req, res) => {
    try {
        const page = parseInt(req.query.page) || 1;
        const limit = parseInt(req.query.limit) || 20;
        const skip = (page - 1) * limit;

        const following = await Follow.find({ 
            follower: req.params.userId, 
            status: 'accepted' 
        })
            .populate('following', 'username fullName avatar isVerified')
            .skip(skip)
            .limit(limit);

        const total = await Follow.countDocuments({ 
            follower: req.params.userId, 
            status: 'accepted' 
        });

        res.json({
            success: true,
            data: following.map(f => f.following),
            pagination: {
                page,
                limit,
                total,
                totalPages: Math.ceil(total / limit)
            }
        });

    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// 15. TÌM KIẾM USER
app.get('/api/search/users', protect, async (req, res) => {
    try {
        const query = req.query.q;
        if (!query) {
            return res.status(400).json({ success: false, message: 'Vui lòng nhập từ khóa tìm kiếm' });
        }

        const users = await User.find({
            $or: [
                { username: { $regex: query, $options: 'i' } },
                { fullName: { $regex: query, $options: 'i' } }
            ]
        })
            .select('username fullName avatar isVerified bio')
            .limit(20);

        res.json({
            success: true,
            data: users
        });

    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// 16. CẬP NHẬT PROFILE
app.put('/api/users/profile', protect, async (req, res) => {
    try {
        const { fullName, bio, avatar, isPrivate } = req.body;

        const updateData = {};
        if (fullName) updateData.fullName = fullName;
        if (bio !== undefined) updateData.bio = bio;
        if (avatar) updateData.avatar = avatar;
        if (isPrivate !== undefined) updateData.isPrivate = isPrivate;

        const user = await User.findByIdAndUpdate(
            req.user._id,
            updateData,
            { new: true, runValidators: true }
        ).select('-password');

        res.json({
            success: true,
            message: 'Cập nhật hồ sơ thành công!',
            data: user
        });

    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// ============ ERROR HANDLER ============
app.use((err, req, res, next) => {
    console.error('Error:', err);
    res.status(err.status || 500).json({
        success: false,
        message: err.message || 'Lỗi server'
    });
});

// ============ HEALTH CHECK ============
app.get('/health', (req, res) => {
    res.json({
        success: true,
        status: 'healthy',
        uptime: process.uptime(),
        timestamp: new Date().toISOString()
    });
});

// ============ START SERVER ============
const startServer = async () => {
    try {
        await mongoose.connect(process.env.MONGODB_URI);
        console.log('✅ MongoDB connected');

        app.listen(process.env.PORT || 5000, () => {
            console.log('========================================');
            console.log('🚀 DUNUKHA SERVER STARTED');
            console.log('========================================');
            console.log(`📡 Port: ${process.env.PORT || 5000}`);
            console.log(`🌐 URL: http://localhost:${process.env.PORT || 5000}`);
            console.log(`🔒 Environment: ${process.env.NODE_ENV}`);
            console.log('========================================');
            console.log('📋 API ENDPOINTS:');
            console.log('   POST   /api/auth/register');
            console.log('   POST   /api/auth/login');
            console.log('   GET    /api/users/me');
            console.log('   GET    /api/users/:username');
            console.log('   POST   /api/posts');
            console.log('   GET    /api/posts/feed');
            console.log('   GET    /api/posts/user/:userId');
            console.log('   POST   /api/posts/:postId/like');
            console.log('   POST   /api/posts/:postId/comments');
            console.log('   GET    /api/posts/:postId/comments');
            console.log('   POST   /api/follow/:userId');
            console.log('   GET    /api/follow/check/:userId');
            console.log('   GET    /api/follow/followers/:userId');
            console.log('   GET    /api/follow/following/:userId');
            console.log('   GET    /api/search/users');
            console.log('   PUT    /api/users/profile');
            console.log('========================================');
        });
    } catch (error) {
        console.error('❌ Failed to start server:', error);
        process.exit(1);
    }
};

startServer();
