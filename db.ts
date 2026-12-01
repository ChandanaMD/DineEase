import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import type {
  AppNotification,
  MenuCategory,
  MenuItem,
  OrderItem,
  OrderRecord,
  OrderStatus,
  OrderStatusEntry,
  PaymentRecord,
  QrTokenRecord,
  Restaurant,
  RestaurantStaffMember,
  RestaurantTable,
  SecurityLog,
  SessionMember,
  TableSession,
  UserProfile,
  WaiterRequest,
} from '../src/types/dineease.ts';
import {
  generateInviteCode,
  generateQrCredentials,
  generateScopedToken,
  hashPassword,
  signQrToken,
} from './security.ts';

export interface StoredProfile extends UserProfile {
  passwordHash: string;
  verificationToken?: string | null;
  resetToken?: string | null;
  resetExpiresAt?: string | null;
}

export interface StoredSessionMember extends SessionMember {
  scopedToken: string;
}

export interface StoredTableSession
  extends Omit<TableSession, 'members' | 'tableNumber' | 'tableDisplayName' | 'zone'> {
  members?: never;
}

export interface StoredWaiterRequest
  extends Omit<WaiterRequest, 'tableNumber' | 'tableDisplayName' | 'assignedWaiterName' | 'otpStatus'> {}

export interface StoredOtpVerification {
  id: string;
  waiterRequestId: string;
  sessionId: string;
  contactInfo: string;
  otpHash: string;
  attempts: number;
  maxAttempts: number;
  isVerified: boolean;
  expiresAt: string;
  createdAt: string;
}

export interface StoredCart {
  id: string;
  sessionId: string;
  couponCode: string | null;
  updatedAt: string;
}

export interface StoredCartItem {
  id: string;
  cartId: string;
  menuItemId: string;
  addedByMemberId: string;
  quantity: number;
  unitPriceInr: number;
  selectedSpice: string | null;
  selectedAddons: Array<{ id: string; name: string; priceInr: number }>;
  specialInstructions: string;
  createdAt: string;
}

export interface StoredOrder {
  id: string;
  orderNumber: string;
  restaurantId: string;
  tableId: string;
  sessionId: string;
  customerProfileId: string | null;
  customerName: string;
  status: OrderStatus;
  subtotalInr: number;
  taxInr: number;
  serviceChargeInr: number;
  discountInr: number;
  totalInr: number;
  couponCode: string | null;
  estimatedPrepMins: number;
  cancellationReason?: string;
  createdAt: string;
  updatedAt: string;
}

export interface ContactSubmission {
  id: string;
  name: string;
  email: string;
  topic: string;
  message: string;
  createdAt: string;
}

export interface DatabaseSchema {
  schemaVersion: number;
  profiles: StoredProfile[];
  restaurants: Restaurant[];
  restaurant_staff: Array<{
    id: string;
    restaurantId: string;
    profileId: string;
    staffRole: 'admin' | 'waiter' | 'chef' | 'manager';
    isActive: boolean;
    createdAt: string;
  }>;
  restaurant_tables: RestaurantTable[];
  qr_tokens: QrTokenRecord[];
  table_sessions: StoredTableSession[];
  session_members: StoredSessionMember[];
  waiter_requests: StoredWaiterRequest[];
  otp_verifications: StoredOtpVerification[];
  menu_categories: MenuCategory[];
  menu_items: Array<Omit<MenuItem, 'categoryName'>>;
  carts: StoredCart[];
  cart_items: StoredCartItem[];
  orders: StoredOrder[];
  order_items: OrderItem[];
  payments: PaymentRecord[];
  order_status_history: OrderStatusEntry[];
  notifications: AppNotification[];
  security_logs: SecurityLog[];
  contact_submissions: ContactSubmission[];
}

const CURRENT_SCHEMA_VERSION = 3;
const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_FILE = path.join(DATA_DIR, 'dineease-db.json');

const AVATAR_PALETTE = ['#987354', '#70513B', '#BF9874', '#493729', '#8A6347', '#A47D5B'];

export function pickAvatarColor(seed: string): string {
  let sum = 0;
  for (let i = 0; i < seed.length; i++) sum += seed.charCodeAt(i);
  return AVATAR_PALETTE[sum % AVATAR_PALETTE.length];
}

export function getInitials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return 'GU';
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
}

function daysAgoIso(days: number, hoursOffset = 0): string {
  return new Date(Date.now() - days * 86400000 - hoursOffset * 3600000).toISOString();
}

function createInitialSeed(): DatabaseSchema {
  const restaurantId = 'rest-cinnamon-table-01';

  const adminId = 'prof-admin-01';
  const waiterId = 'prof-waiter-01';
  const chefId = 'prof-chef-01';
  const customerId = 'prof-cust-01';
  const customer2Id = 'prof-cust-02';

  const profiles: StoredProfile[] = [
    {
      id: customerId,
      email: 'ananya@dineease.demo',
      fullName: 'Ananya Sharma',
      phone: '+91 98450 23190',
      role: 'customer',
      dietaryPreference: 'all',
      emailVerified: true,
      avatarColor: '#987354',
      favoriteItemIds: ['item-butter-chicken', 'item-alfredo-pasta', 'item-tiramisu'],
      createdAt: daysAgoIso(45),
      passwordHash: hashPassword('Customer@123'),
    },
    {
      id: customer2Id,
      email: 'rohan@dineease.demo',
      fullName: 'Rohan Kulkarni',
      phone: '+91 98802 14509',
      role: 'customer',
      dietaryPreference: 'veg',
      emailVerified: true,
      avatarColor: '#70513B',
      favoriteItemIds: ['item-paneer-tikka', 'item-masala-dosa'],
      createdAt: daysAgoIso(22),
      passwordHash: hashPassword('Customer@123'),
    },
    {
      id: waiterId,
      email: 'waiter@cinnamontable.demo',
      fullName: 'Arjun Verma',
      phone: '+91 99001 44510',
      role: 'waiter',
      dietaryPreference: 'all',
      emailVerified: true,
      avatarColor: '#987354',
      favoriteItemIds: [],
      createdAt: daysAgoIso(95),
      passwordHash: hashPassword('Waiter@123'),
    },
    {
      id: chefId,
      email: 'chef@cinnamontable.demo',
      fullName: 'Chef Vikram Nair',
      phone: '+91 99001 44512',
      role: 'chef',
      dietaryPreference: 'all',
      emailVerified: true,
      avatarColor: '#BF9874',
      favoriteItemIds: [],
      createdAt: daysAgoIso(90),
      passwordHash: hashPassword('Chef@123'),
    },
    {
      id: adminId,
      email: 'admin@cinnamontable.demo',
      fullName: 'Meera Deshmukh',
      phone: '+91 98451 88700',
      role: 'admin',
      dietaryPreference: 'all',
      emailVerified: true,
      avatarColor: '#493729',
      favoriteItemIds: [],
      createdAt: daysAgoIso(120),
      passwordHash: hashPassword('Admin@123'),
    },
  ];

  const restaurants: Restaurant[] = [
    {
      id: restaurantId,
      name: 'The Cinnamon Table',
      slug: 'the-cinnamon-table',
      tagline: 'Contemporary Indian & Artisanal Kitchen',
      description:
        'A warm neighborhood dining room in Indiranagar celebrating slow-simmered regional classics, hand-rolled pastas, and small-batch craft beverages.',
      address: '412, 100 Feet Road, Indiranagar, Bengaluru 560038',
      phone: '+91 80 4123 8890',
      email: 'hello@thecinnamontable.in',
      gstin: '29AABCT8421R1Z9',
      taxRate: 5,
      serviceChargeRate: 5,
      openingHours: '11:30 AM – 11:30 PM',
      isActive: true,
    },
  ];

  const restaurant_staff = [
    {
      id: 'rstaff-01',
      restaurantId,
      profileId: adminId,
      staffRole: 'admin' as const,
      isActive: true,
      createdAt: daysAgoIso(120),
    },
    {
      id: 'rstaff-02',
      restaurantId,
      profileId: waiterId,
      staffRole: 'waiter' as const,
      isActive: true,
      createdAt: daysAgoIso(95),
    },
    {
      id: 'rstaff-03',
      restaurantId,
      profileId: chefId,
      staffRole: 'chef' as const,
      isActive: true,
      createdAt: daysAgoIso(90),
    },
  ];

  const tables: RestaurantTable[] = [
    { id: 'tbl-01', restaurantId, tableNumber: 'T01', displayName: 'Table 01', zone: 'Courtyard', capacity: 2, isActive: true, status: 'available' },
    { id: 'tbl-02', restaurantId, tableNumber: 'T02', displayName: 'Table 02', zone: 'Courtyard', capacity: 4, isActive: true, status: 'occupied' },
    { id: 'tbl-03', restaurantId, tableNumber: 'T03', displayName: 'Table 03', zone: 'Main Dining', capacity: 4, isActive: true, status: 'available' },
    { id: 'tbl-04', restaurantId, tableNumber: 'T04', displayName: 'Table 04', zone: 'Main Dining', capacity: 6, isActive: true, status: 'occupied' },
    { id: 'tbl-05', restaurantId, tableNumber: 'T05', displayName: "Chef's Counter", zone: 'Kitchen Bar', capacity: 2, isActive: true, status: 'available' },
    { id: 'tbl-06', restaurantId, tableNumber: 'T06', displayName: 'Table 06', zone: 'Terrace', capacity: 4, isActive: true, status: 'available' },
    { id: 'tbl-07', restaurantId, tableNumber: 'T07', displayName: 'Table 07', zone: 'Terrace', capacity: 6, isActive: false, status: 'inactive' },
    { id: 'tbl-08', restaurantId, tableNumber: 'T08', displayName: 'Table 08', zone: 'Main Dining', capacity: 4, isActive: true, status: 'available' },
  ];

  const futureExpiry = new Date(Date.now() + 30 * 86400000).toISOString();
  const pastExpiry = new Date(Date.now() - 2 * 86400000).toISOString();

  const qr_tokens: QrTokenRecord[] = tables
    .filter((t) => t.isActive)
    .map((t) => {
      const token =
        t.tableNumber === 'T08'
          ? 'DE-T08-9F4A2C7E1B8D30A6'
          : t.tableNumber === 'T03'
          ? 'DE-T03-7D1E5B9A4C2F80E3'
          : generateQrCredentials(restaurantId, t.id, t.tableNumber).token;
      const signature = signQrToken(restaurantId, t.id, token);
      return {
        id: `qr-${t.id}`,
        restaurantId,
        tableId: t.id,
        tableNumber: t.tableNumber,
        token,
        signature,
        expiresAt: futureExpiry,
        isRevoked: false,
        createdAt: daysAgoIso(10),
      };
    });

  qr_tokens.push(
    {
      id: 'qr-expired-demo',
      restaurantId,
      tableId: 'tbl-01',
      tableNumber: 'T01',
      token: 'DE-T01-EXPIRED-DEMO-TOKEN',
      signature: signQrToken(restaurantId, 'tbl-01', 'DE-T01-EXPIRED-DEMO-TOKEN'),
      expiresAt: pastExpiry,
      isRevoked: false,
      createdAt: daysAgoIso(35),
    },
    {
      id: 'qr-revoked-demo',
      restaurantId,
      tableId: 'tbl-03',
      tableNumber: 'T03',
      token: 'DE-T03-REVOKED-DEMO-TOKEN',
      signature: signQrToken(restaurantId, 'tbl-03', 'DE-T03-REVOKED-DEMO-TOKEN'),
      expiresAt: futureExpiry,
      isRevoked: true,
      revokedReason: 'Table QR rotated by manager during shift audit',
      createdAt: daysAgoIso(15),
    }
  );

  // 7 primary categories matching the complete restaurant menu
  const categories: MenuCategory[] = [
    { id: 'cat-veg', restaurantId, name: 'Vegetarian', description: 'Classic Indian & vegetarian specialties crafted fresh', sortOrder: 1, isActive: true },
    { id: 'cat-nonveg', restaurantId, name: 'Non-Vegetarian', description: 'Biryanis, tandoori grills & coastal curries', sortOrder: 2, isActive: true },
    { id: 'cat-starters', restaurantId, name: 'Starters', description: 'Crisp appetisers & small plates fresh off the grill and wok', sortOrder: 3, isActive: true },
    { id: 'cat-italian', restaurantId, name: 'Italian and Continental', description: 'Stone-baked pizzas, creamy pastas & gourmet burgers', sortOrder: 4, isActive: true },
    { id: 'cat-chinese', restaurantId, name: 'Chinese', description: 'Smoky wok noodles, fried rice, rolls & spicy stir-fries', sortOrder: 5, isActive: true },
    { id: 'cat-desserts', restaurantId, name: 'Desserts', description: 'Warm chocolate bakes, cakes & classic Indian sweets', sortOrder: 6, isActive: true },
    { id: 'cat-beverages', restaurantId, name: 'Beverages', description: 'Cold brew coffee, thick shakes, smoothies & coolers', sortOrder: 7, isActive: true },
  ];

  // 63 distinct dishes across 7 categories, each with its own unique verified photograph
  const menu_items: Array<Omit<MenuItem, 'categoryName'>> = [
    // ======================== VEGETARIAN (12) ========================
    {
      id: 'item-paneer-tikka',
      restaurantId,
      categoryId: 'cat-veg',
      name: 'Paneer Tikka',
      description: 'Charcoal-grilled cottage cheese cubes marinated in spiced yogurt, Kashmiri chili, and roasted cumin, served with mint chutney.',
      priceInr: 340,
      imageUrl: '/images/dishes/paneer-tikka.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: true,
      isBestseller: true,
      prepTimeMins: 15,
      rating: 4.9,
      spiceLevels: ['Mild', 'Medium', 'Smoky'],
      addons: [
        { id: 'add-mint-chutney', name: 'Extra Mint & Coriander Chutney', priceInr: 40 },
        { id: 'add-butter-naan', name: 'Tandoori Butter Naan', priceInr: 75 },
      ],
    },
    {
      id: 'item-kadai-paneer',
      restaurantId,
      categoryId: 'cat-veg',
      name: 'Kadai Paneer',
      description: 'Paneer and crisp bell peppers tossed in a freshly pounded coriander-red chili kadai masala.',
      priceInr: 350,
      imageUrl: '/images/dishes/kadai-paneer.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: false,
      isBestseller: false,
      prepTimeMins: 18,
      rating: 4.8,
      spiceLevels: ['Medium', 'Spicy'],
      addons: [{ id: 'add-garlic-naan', name: 'Garlic Butter Naan', priceInr: 85 }],
    },
    {
      id: 'item-shahi-paneer',
      restaurantId,
      categoryId: 'cat-veg',
      name: 'Shahi Paneer',
      description: 'Soft cottage cheese simmered in a velvety saffron, cashew, and cardamom cream gravy.',
      priceInr: 360,
      imageUrl: '/images/dishes/shahi-paneer.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: false,
      isChefRecommended: true,
      isBestseller: false,
      prepTimeMins: 18,
      rating: 4.7,
      spiceLevels: ['Mild', 'Classic'],
      addons: [{ id: 'add-butter-roti', name: 'Tandoori Butter Roti', priceInr: 55 }],
    },
    {
      id: 'item-palak-paneer',
      restaurantId,
      categoryId: 'cat-veg',
      name: 'Palak Paneer',
      description: 'Blanched baby spinach puree tempered with roasted garlic, cumin, and gentle spices folded with paneer.',
      priceInr: 340,
      imageUrl: '/images/dishes/palak-paneer.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: false,
      isBestseller: false,
      prepTimeMins: 16,
      rating: 4.8,
      spiceLevels: ['Mild', 'Medium'],
      addons: [{ id: 'add-jeera-rice', name: 'Steamed Jeera Rice', priceInr: 130 }],
    },
    {
      id: 'item-malai-kofta',
      restaurantId,
      categoryId: 'cat-veg',
      name: 'Malai Kofta',
      description: 'Crisp potato-paneer dumplings stuffed with pistachios and raisins, served in a rich honey-cashew gravy.',
      priceInr: 365,
      imageUrl: '/images/dishes/malai-kofta.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: false,
      isChefRecommended: true,
      isBestseller: false,
      prepTimeMins: 20,
      rating: 4.8,
      spiceLevels: ['Mild', 'Classic'],
      addons: [{ id: 'add-laccha-paratha', name: 'Flaky Laccha Paratha', priceInr: 80 }],
    },
    {
      id: 'item-veg-biryani',
      restaurantId,
      categoryId: 'cat-veg',
      name: 'Veg Biryani',
      description: 'Long-grain saffron basmati rice slow-cooked on dum with garden vegetables, mint, and caramelized onions, served with raita.',
      priceInr: 320,
      imageUrl: '/images/dishes/veg-biryani.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: false,
      isBestseller: true,
      prepTimeMins: 22,
      rating: 4.8,
      spiceLevels: ['Mild', 'Medium', 'Fiery'],
      addons: [{ id: 'add-boondi-raita', name: 'Extra Burani Raita', priceInr: 55 }],
    },
    {
      id: 'item-veg-fried-rice',
      restaurantId,
      categoryId: 'cat-veg',
      extraCategories: ['Chinese'],
      name: 'Veg Fried Rice',
      description: 'Wok-tossed fragrant rice with finely diced carrots, French beans, spring onions, and light soy seasoning.',
      priceInr: 260,
      imageUrl: '/images/dishes/veg-fried-rice.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: false,
      isBestseller: false,
      prepTimeMins: 14,
      rating: 4.6,
      spiceLevels: ['Classic', 'Schezwan'],
      addons: [{ id: 'add-schezwan-dip', name: 'House Schezwan Sauce', priceInr: 40 }],
    },
    {
      id: 'item-masala-dosa',
      restaurantId,
      categoryId: 'cat-veg',
      name: 'Masala Dosa',
      description: 'Golden fermented rice-lentil crepe filled with spiced potato-onion masala, served with coconut chutney and piping hot sambar.',
      priceInr: 210,
      imageUrl: '/images/dishes/masala-dosa.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: true,
      isBestseller: true,
      prepTimeMins: 12,
      rating: 4.9,
      spiceLevels: ['Classic', 'Mysore Red Chili'],
      addons: [{ id: 'add-ghee-roast', name: 'Pure Cow Ghee Finish', priceInr: 45 }],
    },
    {
      id: 'item-rava-dosa',
      restaurantId,
      categoryId: 'cat-veg',
      name: 'Rava Dosa',
      description: 'Crisp netted semolina and rice crepe studded with black pepper, curry leaves, and cashews, paired with trio of chutneys.',
      priceInr: 225,
      imageUrl: '/images/dishes/rava-dosa.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: false,
      isChefRecommended: false,
      isBestseller: false,
      prepTimeMins: 14,
      rating: 4.7,
      spiceLevels: ['Classic', 'Onion Roast'],
      addons: [{ id: 'add-extra-sambar', name: 'Extra Sambar Bowl', priceInr: 40 }],
    },
    {
      id: 'item-chole-bhature',
      restaurantId,
      categoryId: 'cat-veg',
      name: 'Chole Bhature',
      description: 'Pindi-style slow-simmered spiced chickpeas served alongside two fluffy golden bhature, pickled onions, and green chili.',
      priceInr: 260,
      imageUrl: '/images/dishes/chole-bhature.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: false,
      isBestseller: true,
      prepTimeMins: 15,
      rating: 4.9,
      spiceLevels: ['Medium', 'Chatpata Spicy'],
      addons: [{ id: 'add-extra-bhatura', name: 'Single Extra Bhatura', priceInr: 65 }],
    },
    {
      id: 'item-dal-makhani',
      restaurantId,
      categoryId: 'cat-veg',
      name: 'Dal Makhani',
      description: 'Whole black urad lentils slow-simmered overnight with heirloom tomatoes, ginger juliennes, white butter, and cream.',
      priceInr: 330,
      imageUrl: '/images/dishes/dal-makhani.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: true,
      isBestseller: true,
      prepTimeMins: 15,
      rating: 4.9,
      spiceLevels: ['Classic', 'Medium'],
      addons: [{ id: 'add-garlic-naan-2', name: 'Tandoori Garlic Naan', priceInr: 85 }],
    },
    {
      id: 'item-mushroom-masala',
      restaurantId,
      categoryId: 'cat-veg',
      name: 'Mushroom Masala',
      description: 'Tender button mushrooms braised in a caramelized onion, tomato, and roasted kasuri methi masala.',
      priceInr: 325,
      imageUrl: '/images/dishes/mushroom-masala.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: false,
      isChefRecommended: false,
      isBestseller: false,
      prepTimeMins: 16,
      rating: 4.7,
      spiceLevels: ['Mild', 'Medium', 'Spicy'],
      addons: [{ id: 'add-tandoori-roti', name: 'Whole Wheat Roti', priceInr: 50 }],
    },

    // ======================== NON-VEGETARIAN (12) ========================
    {
      id: 'item-chicken-biryani',
      restaurantId,
      categoryId: 'cat-nonveg',
      name: 'Chicken Biryani',
      description: 'Hyderabadi dum-cooked aged basmati layered with succulent spice-marinated chicken, saffron, mint, and fried shallots.',
      priceInr: 390,
      imageUrl: '/images/dishes/chicken-biryani.jpg',
      isVeg: false,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: true,
      isBestseller: true,
      prepTimeMins: 22,
      rating: 4.9,
      spiceLevels: ['Mild', 'Medium', 'Hyderabadi Spicy'],
      addons: [{ id: 'add-mirchi-salan', name: 'Mirchi Ka Salan', priceInr: 60 }],
    },
    {
      id: 'item-mutton-biryani',
      restaurantId,
      categoryId: 'cat-nonveg',
      name: 'Mutton Biryani',
      description: 'Slow-braised tender goat cuts layered under aromatic saffron basmati and whole garam masala, served with raita.',
      priceInr: 480,
      imageUrl: '/images/dishes/mutton-biryani.jpg',
      isVeg: false,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: true,
      isBestseller: true,
      prepTimeMins: 25,
      rating: 4.9,
      spiceLevels: ['Medium', 'Spiced'],
      addons: [{ id: 'add-boiled-egg', name: 'Add Spiced Boiled Egg', priceInr: 40 }],
    },
    {
      id: 'item-butter-chicken',
      restaurantId,
      categoryId: 'cat-nonveg',
      name: 'Butter Chicken',
      description: 'Charcoal-roasted tandoori chicken simmered in velvety tomato-butter makhani sauce finished with fenugreek leaves.',
      priceInr: 420,
      imageUrl: '/images/dishes/butter-chicken.jpg',
      isVeg: false,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: true,
      isBestseller: true,
      prepTimeMins: 20,
      rating: 4.9,
      spiceLevels: ['Mild', 'Classic', 'Medium'],
      addons: [{ id: 'add-naan-bc', name: 'Blistered Garlic Butter Naan', priceInr: 85 }],
    },
    {
      id: 'item-chicken-tikka',
      restaurantId,
      categoryId: 'cat-nonveg',
      name: 'Chicken Tikka',
      description: 'Boneless chicken skewers marinated in hung curd, Kashmiri chili, and ginger-garlic, roasted over glowing charcoal.',
      priceInr: 360,
      imageUrl: '/images/dishes/chicken-tikka.jpg',
      isVeg: false,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: false,
      isBestseller: false,
      prepTimeMins: 16,
      rating: 4.8,
      spiceLevels: ['Classic', 'Smoky Spicy'],
      addons: [{ id: 'add-mint-yogurt', name: 'Mint Yogurt Dip', priceInr: 40 }],
    },
    {
      id: 'item-chicken-65',
      restaurantId,
      categoryId: 'cat-nonveg',
      name: 'Chicken 65',
      description: 'Crispy South Indian spiced chicken morsels tempered with crackling curry leaves, garlic, and green chilies.',
      priceInr: 340,
      imageUrl: '/images/dishes/chicken-65.jpg',
      isVeg: false,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: false,
      isBestseller: true,
      prepTimeMins: 15,
      rating: 4.8,
      spiceLevels: ['Medium', 'Fiery'],
      addons: [],
    },
    {
      id: 'item-chicken-lollipop',
      restaurantId,
      categoryId: 'cat-nonveg',
      name: 'Chicken Lollipop',
      description: 'Frenched crisp chicken drumettes glazed in fiery garlic-chili schezwan reduction with scallions.',
      priceInr: 350,
      imageUrl: '/images/dishes/chicken-lollipop.jpg',
      isVeg: false,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: false,
      isBestseller: false,
      prepTimeMins: 16,
      rating: 4.7,
      spiceLevels: ['Crispy Dry', 'Saucy Schezwan'],
      addons: [{ id: 'add-schezwan-lolly', name: 'Extra Schezwan Dip', priceInr: 40 }],
    },
    {
      id: 'item-chicken-fried-rice',
      restaurantId,
      categoryId: 'cat-nonveg',
      extraCategories: ['Chinese'],
      name: 'Chicken Fried Rice',
      description: 'Smoky high-flame wok fried rice tossed with tender diced chicken, egg, spring onions, and roasted garlic.',
      priceInr: 310,
      imageUrl: '/images/dishes/chicken-fried-rice.jpg',
      isVeg: false,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: false,
      isBestseller: false,
      prepTimeMins: 15,
      rating: 4.7,
      spiceLevels: ['Classic', 'Schezwan Spicy'],
      addons: [{ id: 'add-chili-oil', name: 'House Chili Crisp', priceInr: 45 }],
    },
    {
      id: 'item-tandoori-chicken',
      restaurantId,
      categoryId: 'cat-nonveg',
      name: 'Tandoori Chicken',
      description: 'Half spring chicken marinated overnight in spiced yogurt and mustard oil, clay-oven roasted until smoky and juicy.',
      priceInr: 410,
      imageUrl: '/images/dishes/tandoori-chicken.jpg',
      isVeg: false,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: true,
      isBestseller: false,
      prepTimeMins: 22,
      rating: 4.9,
      spiceLevels: ['Classic', 'Charred Spicy'],
      addons: [{ id: 'add-masala-onion', name: 'Pickled Masala Onions', priceInr: 35 }],
    },
    {
      id: 'item-fish-curry',
      restaurantId,
      categoryId: 'cat-nonveg',
      name: 'Fish Curry',
      description: 'Coastal seer fish simmered in tangy coconut milk, tamarind, turmeric, and tempered curry leaf masala.',
      priceInr: 430,
      imageUrl: '/images/dishes/fish-curry.jpg',
      isVeg: false,
      isAvailable: true,
      isPopular: false,
      isChefRecommended: true,
      isBestseller: false,
      prepTimeMins: 20,
      rating: 4.8,
      spiceLevels: ['Mild Coastal', 'Malabar Spicy'],
      addons: [{ id: 'add-steamed-rice', name: 'Steamed Matta / Basmati Rice', priceInr: 120 }],
    },
    {
      id: 'item-fish-fry',
      restaurantId,
      categoryId: 'cat-nonveg',
      name: 'Fish Fry',
      description: 'Tawa-seared marinated fish fillets coated in Tellicherry pepper, turmeric, and ginger-garlic crust with lime wedges.',
      priceInr: 395,
      imageUrl: '/images/dishes/fish-fry.jpg',
      isVeg: false,
      isAvailable: true,
      isPopular: false,
      isChefRecommended: false,
      isBestseller: false,
      prepTimeMins: 16,
      rating: 4.7,
      spiceLevels: ['Medium', 'Coastal Fiery'],
      addons: [],
    },
    {
      id: 'item-prawn-masala',
      restaurantId,
      categoryId: 'cat-nonveg',
      name: 'Prawn Masala',
      description: 'Juicy tiger prawns folded into a rich roasted onion, tomato, coconut, and aromatic garam masala curry.',
      priceInr: 465,
      imageUrl: '/images/dishes/prawn-masala.jpg',
      isVeg: false,
      isAvailable: true,
      isPopular: false,
      isChefRecommended: true,
      isBestseller: false,
      prepTimeMins: 18,
      rating: 4.8,
      spiceLevels: ['Medium', 'Spicy'],
      addons: [{ id: 'add-malabar-parotta', name: 'Flaky Malabar Parotta', priceInr: 75 }],
    },
    {
      id: 'item-egg-curry',
      restaurantId,
      categoryId: 'cat-nonveg',
      name: 'Egg Curry',
      description: 'Farm-fresh boiled eggs simmered in a slow-cooked spiced onion-tomato dhaba gravy topped with fresh coriander.',
      priceInr: 270,
      imageUrl: '/images/dishes/egg-curry.jpg',
      isVeg: false,
      isAvailable: true,
      isPopular: false,
      isChefRecommended: false,
      isBestseller: false,
      prepTimeMins: 15,
      rating: 4.6,
      spiceLevels: ['Mild', 'Medium', 'Dhaba Spicy'],
      addons: [{ id: 'add-jeera-rice-egg', name: 'Jeera Rice', priceInr: 125 }],
    },

    // ======================== STARTERS (8) ========================
    {
      id: 'item-hara-bhara-kebab',
      restaurantId,
      categoryId: 'cat-starters',
      name: 'Hara Bhara Kebab',
      description: 'Pan-seared spinach, green pea, and roasted potato patties stuffed with spiced paneer and crowned with toasted cashews.',
      priceInr: 265,
      imageUrl: '/images/dishes/hara-bhara-kebab.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: false,
      isBestseller: false,
      prepTimeMins: 14,
      rating: 4.7,
      spiceLevels: ['Mild', 'Medium'],
      addons: [{ id: 'add-tamarind-dip', name: 'Date Tamarind Chutney', priceInr: 35 }],
    },
    {
      id: 'item-paneer-65',
      restaurantId,
      categoryId: 'cat-starters',
      name: 'Paneer 65',
      description: 'Crisp batter-fried cottage cheese tossed with curry leaves, green chili, crushed garlic, and spiced yogurt glaze.',
      priceInr: 310,
      imageUrl: '/images/dishes/paneer-65.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: true,
      isBestseller: false,
      prepTimeMins: 14,
      rating: 4.8,
      spiceLevels: ['Medium', 'Fiery'],
      addons: [],
    },
    {
      id: 'item-crispy-corn',
      restaurantId,
      categoryId: 'cat-starters',
      name: 'Crispy Corn',
      description: 'Golden-fried sweet corn kernels tossed with diced bell peppers, cracked black pepper, spring onions, and tangy lime.',
      priceInr: 245,
      imageUrl: '/images/dishes/crispy-corn.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: false,
      isBestseller: true,
      prepTimeMins: 12,
      rating: 4.8,
      spiceLevels: ['Classic Tangy', 'Spicy Pepper'],
      addons: [],
    },
    {
      id: 'item-veg-manchurian',
      restaurantId,
      categoryId: 'cat-starters',
      name: 'Veg Manchurian',
      description: 'Crispy mixed vegetable dumplings wok-tossed in savory garlic, ginger, soy, and scallion Manchurian glaze.',
      priceInr: 265,
      imageUrl: '/images/dishes/veg-manchurian.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: true,
      isBestseller: true,
      prepTimeMins: 15,
      rating: 4.8,
      spiceLevels: ['Dry', 'Semi-Gravy'],
      addons: [],
    },
    {
      id: 'item-gobi-manchurian',
      restaurantId,
      categoryId: 'cat-starters',
      name: 'Gobi Manchurian',
      description: 'Crunchy cauliflower florets glazed in caramelized garlic-soy chili sauce and garnished with fresh spring greens.',
      priceInr: 255,
      imageUrl: '/images/dishes/gobi-manchurian.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: false,
      isBestseller: false,
      prepTimeMins: 15,
      rating: 4.7,
      spiceLevels: ['Dry', 'Gravy'],
      addons: [],
    },
    {
      id: 'item-chicken-wings',
      restaurantId,
      categoryId: 'cat-starters',
      name: 'Chicken Wings',
      description: 'Six succulent glazed chicken wings tossed in smoky honey-sriracha and roasted garlic butter.',
      priceInr: 345,
      imageUrl: '/images/dishes/chicken-wings.jpg',
      isVeg: false,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: false,
      isBestseller: true,
      prepTimeMins: 16,
      rating: 4.8,
      spiceLevels: ['Smoky BBQ', 'Hot Buffalo'],
      addons: [{ id: 'add-ranch', name: 'Herb Garlic Ranch Dip', priceInr: 45 }],
    },
    {
      id: 'item-chilli-chicken',
      restaurantId,
      categoryId: 'cat-starters',
      extraCategories: ['Chinese'],
      name: 'Chilli Chicken',
      description: 'Wok-seared crispy chicken cubes tossed with bell peppers, green chilies, soy, and cracked pepper.',
      priceInr: 350,
      imageUrl: '/images/dishes/chilli-chicken.jpg',
      isVeg: false,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: true,
      isBestseller: true,
      prepTimeMins: 16,
      rating: 4.9,
      spiceLevels: ['Medium Dry', 'Fiery Gravy'],
      addons: [],
    },
    {
      id: 'item-pepper-chicken',
      restaurantId,
      categoryId: 'cat-starters',
      name: 'Pepper Chicken',
      description: 'Aromatic South Indian roast chicken pan-tossed with freshly cracked Malabar black pepper, fennel, and curry leaves.',
      priceInr: 360,
      imageUrl: '/images/dishes/pepper-chicken.jpg',
      isVeg: false,
      isAvailable: true,
      isPopular: false,
      isChefRecommended: true,
      isBestseller: false,
      prepTimeMins: 18,
      rating: 4.8,
      spiceLevels: ['Medium', 'Peppercorn Fiery'],
      addons: [],
    },

    // ======================== ITALIAN AND CONTINENTAL (10) ========================
    {
      id: 'item-margherita-pizza',
      restaurantId,
      categoryId: 'cat-italian',
      name: 'Margherita Pizza',
      description: 'Stone-baked hand-stretched crust topped with San Marzano tomato sauce, fresh buffalo mozzarella, and basil leaves.',
      priceInr: 360,
      imageUrl: '/images/dishes/margherita-pizza.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: true,
      isBestseller: true,
      prepTimeMins: 16,
      rating: 4.9,
      spiceLevels: ['Classic', 'Chili Flakes'],
      addons: [{ id: 'add-extra-cheese', name: 'Extra Mozzarella Pull', priceInr: 75 }],
    },
    {
      id: 'item-farmhouse-pizza',
      restaurantId,
      categoryId: 'cat-italian',
      name: 'Farmhouse Pizza',
      description: 'Loaded with charred bell peppers, sweet corn, mushrooms, olives, red onions, and melted mozzarella over herb tomato sauce.',
      priceInr: 440,
      imageUrl: '/images/dishes/farmhouse-pizza.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: false,
      isBestseller: false,
      prepTimeMins: 18,
      rating: 4.8,
      spiceLevels: ['Classic', 'Jalapeño Kick'],
      addons: [{ id: 'add-olives', name: 'Extra Black Olives & Corn', priceInr: 55 }],
    },
    {
      id: 'item-peri-peri-pizza',
      restaurantId,
      categoryId: 'cat-italian',
      name: 'Peri Peri Pizza',
      description: 'Fiery peri-peri spiced cottage cheese, roasted peppers, pickled jalapeños, and smoky paprika drizzle on a crisp crust.',
      priceInr: 460,
      imageUrl: '/images/dishes/peri-peri-pizza.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: false,
      isChefRecommended: true,
      isBestseller: false,
      prepTimeMins: 18,
      rating: 4.8,
      spiceLevels: ['Medium Peri', 'Extra Hot'],
      addons: [{ id: 'add-garlic-dip', name: 'Roasted Garlic Aioli', priceInr: 45 }],
    },
    {
      id: 'item-white-sauce-pasta',
      restaurantId,
      categoryId: 'cat-italian',
      name: 'White Sauce Pasta',
      description: 'Silky nutmeg-infused garlic cream béchamel tossed with al dente pasta, sweet corn, broccoli, and parmesan.',
      priceInr: 350,
      imageUrl: '/images/dishes/white-sauce-pasta.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: false,
      isBestseller: true,
      prepTimeMins: 16,
      rating: 4.8,
      spiceLevels: ['Classic Creamy', 'Cracked Pepper'],
      addons: [{ id: 'add-garlic-toast', name: '2 Garlic Toast Slices', priceInr: 70 }],
    },
    {
      id: 'item-red-sauce-pasta',
      restaurantId,
      categoryId: 'cat-italian',
      name: 'Red Sauce Pasta',
      description: 'Penne tossed in vibrant slow-simmered Arrabbiata tomato-basil sauce with roasted garlic, olives, and chili flakes.',
      priceInr: 340,
      imageUrl: '/images/dishes/red-sauce-pasta.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: false,
      isChefRecommended: false,
      isBestseller: false,
      prepTimeMins: 15,
      rating: 4.7,
      spiceLevels: ['Mild', 'Spicy Arrabbiata'],
      addons: [{ id: 'add-parmesan', name: 'Aged Parmesan Shavings', priceInr: 60 }],
    },
    {
      id: 'item-alfredo-pasta',
      restaurantId,
      categoryId: 'cat-italian',
      name: 'Alfredo Pasta',
      description: 'Hand-rolled tagliatelle folded in velvety aged Parmigiano-Reggiano butter emulsion with sautéed mushrooms and herbs.',
      priceInr: 370,
      imageUrl: '/images/dishes/alfredo-pasta.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: true,
      isBestseller: false,
      prepTimeMins: 17,
      rating: 4.9,
      spiceLevels: ['Classic'],
      addons: [{ id: 'add-truffle-drizzle', name: 'Truffle Oil Drizzle', priceInr: 95 }],
    },
    {
      id: 'item-garlic-bread',
      restaurantId,
      categoryId: 'cat-italian',
      name: 'Garlic Bread',
      description: 'Oven-toasted artisan baguette slices brushed with roasted garlic herb butter and fresh chopped parsley.',
      priceInr: 185,
      imageUrl: '/images/dishes/garlic-bread.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: false,
      isBestseller: false,
      prepTimeMins: 10,
      rating: 4.7,
      spiceLevels: ['Classic', 'Cheesy'],
      addons: [{ id: 'add-melted-mozz', name: 'Baked Mozzarella Topping', priceInr: 60 }],
    },
    {
      id: 'item-veg-burger',
      restaurantId,
      categoryId: 'cat-italian',
      name: 'Veg Burger',
      description: 'Crispy herb-vegetable and cheese patty layered with crisp lettuce, tomato, pickled gherkins, and burger sauce on a sesame brioche bun.',
      priceInr: 235,
      imageUrl: '/images/dishes/veg-burger.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: false,
      isBestseller: false,
      prepTimeMins: 14,
      rating: 4.7,
      spiceLevels: ['Classic', 'Chipotle'],
      addons: [{ id: 'add-cheddar-v', name: 'Double Cheddar Slice', priceInr: 45 }],
    },
    {
      id: 'item-chicken-burger',
      restaurantId,
      categoryId: 'cat-italian',
      name: 'Chicken Burger',
      description: 'Crunchy buttermilk-brined chicken fillet with melted cheddar, crisp iceberg lettuce, and smoky mayo in a toasted sesame bun.',
      priceInr: 285,
      imageUrl: '/images/dishes/chicken-burger.jpg',
      isVeg: false,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: true,
      isBestseller: true,
      prepTimeMins: 15,
      rating: 4.8,
      spiceLevels: ['Classic', 'Nashville Spicy'],
      addons: [{ id: 'add-fries-combo', name: 'Side of Salted Fries', priceInr: 95 }],
    },
    {
      id: 'item-french-fries',
      restaurantId,
      categoryId: 'cat-italian',
      name: 'French Fries',
      description: 'Twice-fried golden skin-on potato fries dusted with sea salt and mild paprika, served piping hot with ketchup.',
      priceInr: 165,
      imageUrl: '/images/dishes/french-fries.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: false,
      isBestseller: true,
      prepTimeMins: 10,
      rating: 4.7,
      spiceLevels: ['Classic Salted', 'Peri Peri Dust'],
      addons: [{ id: 'add-cheese-sauce', name: 'Warm Cheddar Dip', priceInr: 55 }],
    },

    // ======================== CHINESE (5 primary + 3 cross-listed = 8 total) ========================
    {
      id: 'item-hakka-noodles',
      restaurantId,
      categoryId: 'cat-chinese',
      name: 'Hakka Noodles',
      description: 'High-flame wok-tossed noodles with julienned cabbage, carrots, bell peppers, burnt garlic, and dark soy.',
      priceInr: 280,
      imageUrl: '/images/dishes/hakka-noodles.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: false,
      isBestseller: true,
      prepTimeMins: 14,
      rating: 4.8,
      spiceLevels: ['Classic', 'Extra Garlic'],
      addons: [],
    },
    {
      id: 'item-schezwan-noodles',
      restaurantId,
      categoryId: 'cat-chinese',
      name: 'Schezwan Noodles',
      description: 'Fiery wok-tossed noodles coated in house-made red chili Schezwan paste, roasted sesame, and crunchy vegetables.',
      priceInr: 295,
      imageUrl: '/images/dishes/schezwan-noodles.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: true,
      isBestseller: false,
      prepTimeMins: 15,
      rating: 4.8,
      spiceLevels: ['Medium', 'Sichuan Fiery'],
      addons: [],
    },
    {
      id: 'item-spring-rolls',
      restaurantId,
      categoryId: 'cat-chinese',
      name: 'Spring Rolls',
      description: 'Crisp golden pastry rolls packed with seasoned glass noodles, shredded cabbage, and bell peppers with sweet chili dip.',
      priceInr: 230,
      imageUrl: '/images/dishes/spring-rolls.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: false,
      isBestseller: false,
      prepTimeMins: 13,
      rating: 4.7,
      spiceLevels: ['Classic'],
      addons: [],
    },
    {
      id: 'item-chilli-paneer',
      restaurantId,
      categoryId: 'cat-chinese',
      name: 'Chilli Paneer',
      description: 'Wok-tossed golden cottage cheese cubes glazed in savory soy, green chilies, garlic, and crisp capsicum.',
      priceInr: 320,
      imageUrl: '/images/dishes/chilli-paneer.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: true,
      isBestseller: true,
      prepTimeMins: 15,
      rating: 4.9,
      spiceLevels: ['Dry Starter', 'Semi-Gravy'],
      addons: [],
    },
    {
      id: 'item-manchow-soup',
      restaurantId,
      categoryId: 'cat-chinese',
      name: 'Manchow Soup',
      description: 'Hot and savory soy-garlic vegetable broth simmered with ginger and mushrooms, crowned with crispy fried noodles.',
      priceInr: 185,
      imageUrl: '/images/dishes/manchow-soup.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: false,
      isChefRecommended: false,
      isBestseller: false,
      prepTimeMins: 10,
      rating: 4.7,
      spiceLevels: ['Classic Pepper', 'Spicy'],
      addons: [{ id: 'add-crispy-noodles', name: 'Extra Crispy Noodles', priceInr: 30 }],
    },

    // ======================== DESSERTS (8) ========================
    {
      id: 'item-chocolate-brownie',
      restaurantId,
      categoryId: 'cat-desserts',
      name: 'Chocolate Brownie',
      description: 'Dense, fudgy dark Belgian chocolate brownie baked to a crisp crackled top with roasted walnut notes.',
      priceInr: 220,
      imageUrl: '/images/dishes/chocolate-brownie.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: false,
      isBestseller: true,
      prepTimeMins: 8,
      rating: 4.8,
      spiceLevels: ['Warm'],
      addons: [{ id: 'add-vanilla-scoop', name: 'Vanilla Bean Ice Cream Scoop', priceInr: 75 }],
    },
    {
      id: 'item-chocolate-lava-cake',
      restaurantId,
      categoryId: 'cat-desserts',
      name: 'Chocolate Lava Cake',
      description: 'Warm dark cocoa sponge revealing a molten bittersweet chocolate ganache center, dusted with powdered sugar.',
      priceInr: 265,
      imageUrl: '/images/dishes/chocolate-lava-cake.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: true,
      isBestseller: true,
      prepTimeMins: 12,
      rating: 4.9,
      spiceLevels: ['Freshly Baked'],
      addons: [{ id: 'add-vanilla-lava', name: 'Vanilla Gelato Pairing', priceInr: 80 }],
    },
    {
      id: 'item-cheesecake',
      restaurantId,
      categoryId: 'cat-desserts',
      name: 'Cheesecake',
      description: 'Light, cloud-soft baked cream cheese cake with golden caramelized top and delicate vanilla aroma.',
      priceInr: 290,
      imageUrl: '/images/dishes/cheesecake.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: false,
      isChefRecommended: true,
      isBestseller: false,
      prepTimeMins: 6,
      rating: 4.8,
      spiceLevels: ['Chilled'],
      addons: [{ id: 'add-berry-compote', name: 'Warm Berry Compote', priceInr: 55 }],
    },
    {
      id: 'item-gulab-jamun',
      restaurantId,
      categoryId: 'cat-desserts',
      name: 'Gulab Jamun',
      description: 'Two warm golden khoya dumplings steeped in rose-cardamom saffron sugar syrup.',
      priceInr: 155,
      imageUrl: '/images/dishes/gulab-jamun.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: false,
      isBestseller: true,
      prepTimeMins: 6,
      rating: 4.9,
      spiceLevels: ['Warm Syrup'],
      addons: [{ id: 'add-rabri', name: 'Thick Malai Rabri', priceInr: 65 }],
    },
    {
      id: 'item-rasmalai',
      restaurantId,
      categoryId: 'cat-desserts',
      name: 'Rasmalai',
      description: 'Delicate poached paneer discs chilled in saffron-cardamom milk garnished with slivered almonds and pistachios.',
      priceInr: 185,
      imageUrl: '/images/dishes/rasmalai.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: true,
      isBestseller: false,
      prepTimeMins: 5,
      rating: 4.9,
      spiceLevels: ['Chilled'],
      addons: [],
    },
    {
      id: 'item-ice-cream-sundae',
      restaurantId,
      categoryId: 'cat-desserts',
      name: 'Ice Cream Sundae',
      description: 'Creamy vanilla bean scoops served in a crisp waffle basket with strawberry compote, whipped cream, and maraschino cherry.',
      priceInr: 235,
      imageUrl: '/images/dishes/ice-cream-sundae.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: false,
      isChefRecommended: false,
      isBestseller: false,
      prepTimeMins: 6,
      rating: 4.7,
      spiceLevels: ['Chilled'],
      addons: [{ id: 'add-choco-fudge', name: 'Hot Chocolate Fudge Drizzle', priceInr: 50 }],
    },
    {
      id: 'item-tiramisu',
      restaurantId,
      categoryId: 'cat-desserts',
      name: 'Tiramisu',
      description: 'Espresso-soaked savoiardi layered with whipped mascarpone mousse and finished with Dutch cocoa dusting.',
      priceInr: 320,
      imageUrl: '/images/dishes/tiramisu.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: true,
      isBestseller: true,
      prepTimeMins: 6,
      rating: 4.9,
      spiceLevels: ['Classic'],
      addons: [],
    },
    {
      id: 'item-red-velvet-cake',
      restaurantId,
      categoryId: 'cat-desserts',
      name: 'Red Velvet Cake',
      description: 'Velvety cocoa-crimson sponge layered with whipped cream cheese frosting, berry reduction, and dark chocolate curls.',
      priceInr: 280,
      imageUrl: '/images/dishes/red-velvet-cake.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: false,
      isChefRecommended: true,
      isBestseller: false,
      prepTimeMins: 6,
      rating: 4.8,
      spiceLevels: ['Chilled'],
      addons: [],
    },

    // ======================== BEVERAGES (8) ========================
    {
      id: 'item-fresh-lime-soda',
      restaurantId,
      categoryId: 'cat-beverages',
      name: 'Fresh Lime Soda',
      description: 'Chilled sparkling soda shaken with freshly squeezed Gondhoraj lime juice, mint sprigs, and black salt.',
      priceInr: 120,
      imageUrl: '/images/dishes/fresh-lime-soda.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: false,
      isBestseller: true,
      prepTimeMins: 4,
      rating: 4.8,
      spiceLevels: ['Sweet & Salted', 'Salted Masala', 'Sweet'],
      addons: [],
    },
    {
      id: 'item-mango-milkshake',
      restaurantId,
      categoryId: 'cat-beverages',
      name: 'Mango Milkshake',
      description: 'Thick chilled Alphonso mango puree blended with creamy milk and a hint of cardamom.',
      priceInr: 185,
      imageUrl: '/images/dishes/mango-milkshake.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: false,
      isBestseller: false,
      prepTimeMins: 5,
      rating: 4.8,
      spiceLevels: ['Chilled'],
      addons: [{ id: 'add-mango-scoop', name: 'Top with Mango Ice Cream', priceInr: 55 }],
    },
    {
      id: 'item-chocolate-milkshake',
      restaurantId,
      categoryId: 'cat-beverages',
      name: 'Chocolate Milkshake',
      description: 'Rich Belgian chocolate fudge spun thick with chilled whole milk and cocoa cream.',
      priceInr: 195,
      imageUrl: '/images/dishes/chocolate-milkshake.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: false,
      isBestseller: true,
      prepTimeMins: 5,
      rating: 4.8,
      spiceLevels: ['Chilled'],
      addons: [{ id: 'add-whipped-choco', name: 'Whipped Cream Crown', priceInr: 35 }],
    },
    {
      id: 'item-cold-coffee',
      restaurantId,
      categoryId: 'cat-beverages',
      name: 'Cold Coffee',
      description: 'Double-shot Chikmagalur arabica espresso whisked over ice with chilled milk, brown sugar, and crema.',
      priceInr: 190,
      imageUrl: '/images/dishes/cold-coffee.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: true,
      isBestseller: true,
      prepTimeMins: 5,
      rating: 4.9,
      spiceLevels: ['Classic', 'Strong Espresso'],
      addons: [{ id: 'add-vanilla-coffee', name: 'Vanilla Ice Cream Float', priceInr: 55 }],
    },
    {
      id: 'item-oreo-shake',
      restaurantId,
      categoryId: 'cat-beverages',
      name: 'Oreo Shake',
      description: 'Creamy vanilla ice cream blended with crushed dark chocolate Oreo cookies and topped with cookie crumble.',
      priceInr: 210,
      imageUrl: '/images/dishes/oreo-shake.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: false,
      isBestseller: false,
      prepTimeMins: 5,
      rating: 4.8,
      spiceLevels: ['Thick Shake'],
      addons: [],
    },
    {
      id: 'item-fresh-orange-juice',
      restaurantId,
      categoryId: 'cat-beverages',
      name: 'Fresh Orange Juice',
      description: '100% cold-pressed Nagpur Valencia oranges poured over ice with zero added sugar.',
      priceInr: 165,
      imageUrl: '/images/dishes/fresh-orange-juice.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: false,
      isChefRecommended: false,
      isBestseller: false,
      prepTimeMins: 5,
      rating: 4.7,
      spiceLevels: ['No Ice', 'Chilled'],
      addons: [],
    },
    {
      id: 'item-strawberry-smoothie',
      restaurantId,
      categoryId: 'cat-beverages',
      name: 'Strawberry Smoothie',
      description: 'Fresh Mahabaleshwar strawberries blended with chilled Greek yogurt, honey, and whipped cream.',
      priceInr: 205,
      imageUrl: '/images/dishes/strawberry-smoothie.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: false,
      isChefRecommended: true,
      isBestseller: false,
      prepTimeMins: 5,
      rating: 4.8,
      spiceLevels: ['Chilled'],
      addons: [],
    },
    {
      id: 'item-mojito',
      restaurantId,
      categoryId: 'cat-beverages',
      name: 'Mojito',
      description: 'Alcohol-free virgin cooler muddled with garden mint leaves, fresh lime wedges, cane sugar, and club soda.',
      priceInr: 175,
      imageUrl: '/images/dishes/mojito.jpg',
      isVeg: true,
      isAvailable: true,
      isPopular: true,
      isChefRecommended: true,
      isBestseller: true,
      prepTimeMins: 4,
      rating: 4.9,
      spiceLevels: ['Classic Mint Lime', 'Green Apple Twist'],
      addons: [],
    },
  ];

  // Active Demo Sessions on T02 and T04 (pre-verified so existing orders work seamlessly)
  const sessT02Id = 'sess-demo-t02';
  const sessT04Id = 'sess-demo-t04';
  const sessPast1Id = 'sess-past-01';
  const sessPast2Id = 'sess-past-02';

  const table_sessions: StoredTableSession[] = [
    {
      id: sessT02Id,
      restaurantId,
      tableId: 'tbl-02',
      qrTokenId: 'qr-tbl-02',
      inviteCode: 'T02-A4F81B',
      status: 'active',
      otpVerified: true,
      hostMemberId: 'mem-t02-01',
      createdAt: daysAgoIso(0, 0.5),
      expiresAt: futureExpiry,
    },
    {
      id: sessT04Id,
      restaurantId,
      tableId: 'tbl-04',
      qrTokenId: 'qr-tbl-04',
      inviteCode: 'T04-9B2C11',
      status: 'active',
      otpVerified: true,
      hostMemberId: 'mem-t04-01',
      createdAt: daysAgoIso(0, 1.2),
      expiresAt: futureExpiry,
    },
    {
      id: sessPast1Id,
      restaurantId,
      tableId: 'tbl-08',
      qrTokenId: 'qr-tbl-08',
      inviteCode: 'T08-PAST01',
      status: 'completed',
      otpVerified: true,
      hostMemberId: 'mem-past-01',
      createdAt: daysAgoIso(1, 2),
      expiresAt: futureExpiry,
    },
    {
      id: sessPast2Id,
      restaurantId,
      tableId: 'tbl-03',
      qrTokenId: 'qr-tbl-03',
      inviteCode: 'T03-PAST02',
      status: 'completed',
      otpVerified: true,
      hostMemberId: 'mem-past-02',
      createdAt: daysAgoIso(3, 4),
      expiresAt: futureExpiry,
    },
  ];

  const session_members: StoredSessionMember[] = [
    {
      id: 'mem-t02-01',
      sessionId: sessT02Id,
      profileId: customer2Id,
      guestName: 'Rohan Kulkarni',
      contactInfo: '+91 98802 14509',
      avatarInitials: 'RK',
      avatarColor: '#70513B',
      isHost: true,
      otpVerified: true,
      scopedToken: generateScopedToken(),
      joinedAt: daysAgoIso(0, 0.5),
    },
    {
      id: 'mem-t04-01',
      sessionId: sessT04Id,
      profileId: null,
      guestName: 'Kabir Mehta',
      contactInfo: '+91 98451 11223',
      avatarInitials: 'KM',
      avatarColor: '#987354',
      isHost: true,
      otpVerified: true,
      scopedToken: generateScopedToken(),
      joinedAt: daysAgoIso(0, 1.2),
    },
    {
      id: 'mem-past-01',
      sessionId: sessPast1Id,
      profileId: customerId,
      guestName: 'Ananya Sharma',
      contactInfo: '+91 98450 23190',
      avatarInitials: 'AS',
      avatarColor: '#987354',
      isHost: true,
      otpVerified: true,
      scopedToken: generateScopedToken(),
      joinedAt: daysAgoIso(1, 2),
    },
    {
      id: 'mem-past-02',
      sessionId: sessPast2Id,
      profileId: customerId,
      guestName: 'Ananya Sharma',
      contactInfo: '+91 98450 23190',
      avatarInitials: 'AS',
      avatarColor: '#987354',
      isHost: true,
      otpVerified: true,
      scopedToken: generateScopedToken(),
      joinedAt: daysAgoIso(3, 4),
    },
  ];

  const waiter_requests: StoredWaiterRequest[] = [
    {
      id: 'wreq-demo-01',
      restaurantId,
      tableId: 'tbl-02',
      sessionId: sessT02Id,
      guestName: 'Rohan Kulkarni',
      contactInfo: '+91 98802 14509',
      requestType: 'menu_access',
      note: 'Seated in Courtyard, requesting menu verification.',
      status: 'verified',
      assignedWaiterId: waiterId,
      createdAt: daysAgoIso(0, 0.52),
      updatedAt: daysAgoIso(0, 0.5),
    },
  ];

  const carts: StoredCart[] = [
    { id: 'cart-t02', sessionId: sessT02Id, couponCode: null, updatedAt: daysAgoIso(0, 0.5) },
    { id: 'cart-t04', sessionId: sessT04Id, couponCode: null, updatedAt: daysAgoIso(0, 1.2) },
  ];

  const orders: StoredOrder[] = [
    {
      id: 'ord-live-01',
      orderNumber: 'DE-2026-8412',
      restaurantId,
      tableId: 'tbl-02',
      sessionId: sessT02Id,
      customerProfileId: customer2Id,
      customerName: 'Rohan Kulkarni',
      status: 'Preparing',
      subtotalInr: 1040,
      taxInr: 52,
      serviceChargeInr: 52,
      discountInr: 0,
      totalInr: 1144,
      couponCode: null,
      estimatedPrepMins: 18,
      createdAt: daysAgoIso(0, 0.35),
      updatedAt: daysAgoIso(0, 0.2),
    },
    {
      id: 'ord-live-02',
      orderNumber: 'DE-2026-8413',
      restaurantId,
      tableId: 'tbl-04',
      sessionId: sessT04Id,
      customerProfileId: null,
      customerName: 'Kabir Mehta',
      status: 'Order Placed',
      subtotalInr: 740,
      taxInr: 33.3,
      serviceChargeInr: 33.3,
      discountInr: 74,
      totalInr: 732.6,
      couponCode: 'EASE10',
      estimatedPrepMins: 20,
      createdAt: daysAgoIso(0, 0.08),
      updatedAt: daysAgoIso(0, 0.08),
    },
    {
      id: 'ord-hist-01',
      orderNumber: 'DE-2026-8390',
      restaurantId,
      tableId: 'tbl-08',
      sessionId: sessPast1Id,
      customerProfileId: customerId,
      customerName: 'Ananya Sharma',
      status: 'Delivered',
      subtotalInr: 1130,
      taxInr: 49,
      serviceChargeInr: 49,
      discountInr: 150,
      totalInr: 1078,
      couponCode: 'WELCOME150',
      estimatedPrepMins: 20,
      createdAt: daysAgoIso(1, 2),
      updatedAt: daysAgoIso(1, 1.4),
    },
    {
      id: 'ord-hist-02',
      orderNumber: 'DE-2026-8355',
      restaurantId,
      tableId: 'tbl-03',
      sessionId: sessPast2Id,
      customerProfileId: customerId,
      customerName: 'Ananya Sharma',
      status: 'Delivered',
      subtotalInr: 880,
      taxInr: 44,
      serviceChargeInr: 44,
      discountInr: 0,
      totalInr: 968,
      couponCode: null,
      estimatedPrepMins: 18,
      createdAt: daysAgoIso(3, 4),
      updatedAt: daysAgoIso(3, 3.5),
    },
    {
      id: 'ord-hist-03',
      orderNumber: 'DE-2026-8310',
      restaurantId,
      tableId: 'tbl-05',
      sessionId: sessPast2Id,
      customerProfileId: customer2Id,
      customerName: 'Rohan Kulkarni',
      status: 'Delivered',
      subtotalInr: 1350,
      taxInr: 60.75,
      serviceChargeInr: 60.75,
      discountInr: 135,
      totalInr: 1336.5,
      couponCode: 'EASE10',
      estimatedPrepMins: 22,
      createdAt: daysAgoIso(5, 3),
      updatedAt: daysAgoIso(5, 2.3),
    },
    {
      id: 'ord-hist-04',
      orderNumber: 'DE-2026-8284',
      restaurantId,
      tableId: 'tbl-01',
      sessionId: sessPast1Id,
      customerProfileId: null,
      customerName: 'Siddharth Rao',
      status: 'Cancelled',
      subtotalInr: 340,
      taxInr: 17,
      serviceChargeInr: 17,
      discountInr: 0,
      totalInr: 374,
      couponCode: null,
      estimatedPrepMins: 15,
      cancellationReason: 'Guest requested table change before kitchen confirmation',
      createdAt: daysAgoIso(6, 5),
      updatedAt: daysAgoIso(6, 4.9),
    },
  ];

  const order_items: OrderItem[] = [
    {
      id: 'oi-01',
      orderId: 'ord-live-01',
      menuItemId: 'item-paneer-tikka',
      itemName: 'Paneer Tikka',
      addedByName: 'Rohan Kulkarni',
      quantity: 2,
      unitPriceInr: 340,
      lineTotalInr: 680,
      selectedSpice: 'Medium',
      selectedAddons: [],
      specialInstructions: 'Extra charred edges',
    },
    {
      id: 'oi-02',
      orderId: 'ord-live-01',
      menuItemId: 'item-margherita-pizza',
      itemName: 'Margherita Pizza',
      addedByName: 'Rohan Kulkarni',
      quantity: 1,
      unitPriceInr: 360,
      lineTotalInr: 360,
      selectedSpice: 'Classic',
      selectedAddons: [],
      specialInstructions: '',
    },
    {
      id: 'oi-03',
      orderId: 'ord-live-02',
      menuItemId: 'item-butter-chicken',
      itemName: 'Butter Chicken',
      addedByName: 'Kabir Mehta',
      quantity: 1,
      unitPriceInr: 420,
      lineTotalInr: 420,
      selectedSpice: 'Classic',
      selectedAddons: [],
      specialInstructions: 'Less cream',
    },
    {
      id: 'oi-04',
      orderId: 'ord-live-02',
      menuItemId: 'item-veg-biryani',
      itemName: 'Veg Biryani',
      addedByName: 'Divya Menon',
      quantity: 1,
      unitPriceInr: 320,
      lineTotalInr: 320,
      selectedSpice: 'Medium',
      selectedAddons: [],
      specialInstructions: '',
    },
    {
      id: 'oi-05',
      orderId: 'ord-hist-01',
      menuItemId: 'item-alfredo-pasta',
      itemName: 'Alfredo Pasta',
      addedByName: 'Ananya Sharma',
      quantity: 1,
      unitPriceInr: 370,
      lineTotalInr: 370,
      selectedSpice: 'Classic',
      selectedAddons: [],
      specialInstructions: '',
    },
    {
      id: 'oi-06',
      orderId: 'ord-hist-01',
      menuItemId: 'item-butter-chicken',
      itemName: 'Butter Chicken',
      addedByName: 'Devika Joshi',
      quantity: 1,
      unitPriceInr: 420,
      lineTotalInr: 420,
      selectedSpice: 'Medium',
      selectedAddons: [],
      specialInstructions: '',
    },
    {
      id: 'oi-07',
      orderId: 'ord-hist-01',
      menuItemId: 'item-paneer-tikka',
      itemName: 'Paneer Tikka',
      addedByName: 'Ananya Sharma',
      quantity: 1,
      unitPriceInr: 340,
      lineTotalInr: 340,
      selectedSpice: 'Smoky',
      selectedAddons: [],
      specialInstructions: '',
    },
    {
      id: 'oi-08',
      orderId: 'ord-hist-02',
      menuItemId: 'item-hakka-noodles',
      itemName: 'Hakka Noodles',
      addedByName: 'Ananya Sharma',
      quantity: 2,
      unitPriceInr: 280,
      lineTotalInr: 560,
      selectedSpice: 'Classic',
      selectedAddons: [],
      specialInstructions: '',
    },
    {
      id: 'oi-09',
      orderId: 'ord-hist-02',
      menuItemId: 'item-tiramisu',
      itemName: 'Tiramisu',
      addedByName: 'Ananya Sharma',
      quantity: 1,
      unitPriceInr: 320,
      lineTotalInr: 320,
      selectedSpice: 'Classic',
      selectedAddons: [],
      specialInstructions: '',
    },
    {
      id: 'oi-10',
      orderId: 'ord-hist-03',
      menuItemId: 'item-dal-makhani',
      itemName: 'Dal Makhani',
      addedByName: 'Rohan Kulkarni',
      quantity: 2,
      unitPriceInr: 330,
      lineTotalInr: 660,
      selectedSpice: 'Classic',
      selectedAddons: [],
      specialInstructions: '',
    },
    {
      id: 'oi-11',
      orderId: 'ord-hist-03',
      menuItemId: 'item-white-sauce-pasta',
      itemName: 'White Sauce Pasta',
      addedByName: 'Rohan Kulkarni',
      quantity: 1,
      unitPriceInr: 350,
      lineTotalInr: 350,
      selectedSpice: 'Classic Creamy',
      selectedAddons: [],
      specialInstructions: '',
    },
    {
      id: 'oi-12',
      orderId: 'ord-hist-03',
      menuItemId: 'item-paneer-tikka',
      itemName: 'Paneer Tikka',
      addedByName: 'Rohan Kulkarni',
      quantity: 1,
      unitPriceInr: 340,
      lineTotalInr: 340,
      selectedSpice: 'Mild',
      selectedAddons: [],
      specialInstructions: '',
    },
    {
      id: 'oi-13',
      orderId: 'ord-hist-04',
      menuItemId: 'item-paneer-tikka',
      itemName: 'Paneer Tikka',
      addedByName: 'Siddharth Rao',
      quantity: 1,
      unitPriceInr: 340,
      lineTotalInr: 340,
      selectedSpice: 'Medium',
      selectedAddons: [],
      specialInstructions: '',
    },
  ];

  const payments: PaymentRecord[] = [
    {
      id: 'pay-01',
      orderId: 'ord-live-01',
      method: 'UPI',
      provider: 'demo',
      gatewayOrderId: 'demo_ord_8412',
      gatewayPaymentId: 'demo_pay_8412',
      amountInr: 1144,
      status: 'paid',
      upiVpa: 'rohan@okicici',
      verifiedAt: daysAgoIso(0, 0.35),
      createdAt: daysAgoIso(0, 0.35),
    },
    {
      id: 'pay-02',
      orderId: 'ord-live-02',
      method: 'Credit Card',
      provider: 'demo',
      gatewayOrderId: 'demo_ord_8413',
      gatewayPaymentId: 'demo_pay_8413',
      amountInr: 732.6,
      status: 'paid',
      cardLast4: '4829',
      verifiedAt: daysAgoIso(0, 0.08),
      createdAt: daysAgoIso(0, 0.08),
    },
    {
      id: 'pay-03',
      orderId: 'ord-hist-01',
      method: 'UPI',
      provider: 'demo',
      gatewayOrderId: 'demo_ord_8390',
      gatewayPaymentId: 'demo_pay_8390',
      amountInr: 1078,
      status: 'paid',
      upiVpa: 'ananya@okhdfcbank',
      verifiedAt: daysAgoIso(1, 2),
      createdAt: daysAgoIso(1, 2),
    },
    {
      id: 'pay-04',
      orderId: 'ord-hist-02',
      method: 'Debit Card',
      provider: 'demo',
      gatewayOrderId: 'demo_ord_8355',
      gatewayPaymentId: 'demo_pay_8355',
      amountInr: 968,
      status: 'paid',
      cardLast4: '9104',
      verifiedAt: daysAgoIso(3, 4),
      createdAt: daysAgoIso(3, 4),
    },
    {
      id: 'pay-05',
      orderId: 'ord-hist-03',
      method: 'UPI',
      provider: 'demo',
      gatewayOrderId: 'demo_ord_8310',
      gatewayPaymentId: 'demo_pay_8310',
      amountInr: 1336.5,
      status: 'paid',
      upiVpa: 'rohan@okicici',
      verifiedAt: daysAgoIso(5, 3),
      createdAt: daysAgoIso(5, 3),
    },
    {
      id: 'pay-06',
      orderId: 'ord-hist-04',
      method: 'UPI',
      provider: 'demo',
      gatewayOrderId: 'demo_ord_8284',
      gatewayPaymentId: 'demo_pay_8284',
      amountInr: 374,
      status: 'refunded',
      upiVpa: 'siddharth@ybl',
      verifiedAt: daysAgoIso(6, 5),
      createdAt: daysAgoIso(6, 5),
    },
  ];

  const order_status_history: OrderStatusEntry[] = [
    { id: 'osh-01', orderId: 'ord-live-01', status: 'Order Placed', note: 'Order placed from Table 02', updatedByName: 'Rohan Kulkarni', createdAt: daysAgoIso(0, 0.35) },
    { id: 'osh-02', orderId: 'ord-live-01', status: 'Received by Waiter', note: 'Reviewed by Arjun Verma', updatedByName: 'Arjun Verma', createdAt: daysAgoIso(0, 0.33) },
    { id: 'osh-03', orderId: 'ord-live-01', status: 'Sent to Kitchen', note: 'Forwarded to kitchen pass', updatedByName: 'Arjun Verma', createdAt: daysAgoIso(0, 0.3) },
    { id: 'osh-04', orderId: 'ord-live-01', status: 'Preparing', note: 'Tandoor & stone oven firing', updatedByName: 'Chef Vikram Nair', createdAt: daysAgoIso(0, 0.2) },
    { id: 'osh-05', orderId: 'ord-live-02', status: 'Order Placed', note: 'New order placed from Table 04', updatedByName: 'Kabir Mehta', createdAt: daysAgoIso(0, 0.08) },
    { id: 'osh-06', orderId: 'ord-hist-01', status: 'Order Placed', note: 'Order placed from Table 08', updatedByName: 'Ananya Sharma', createdAt: daysAgoIso(1, 2) },
    { id: 'osh-07', orderId: 'ord-hist-01', status: 'Delivered', note: 'Served at Table 08', updatedByName: 'Arjun Verma', createdAt: daysAgoIso(1, 1.4) },
  ];

  const notifications: AppNotification[] = [
    {
      id: 'notif-01',
      restaurantId,
      targetRole: 'waiter',
      title: 'New Order · Table 04',
      message: 'Order DE-2026-8413 placed by Kabir Mehta. Review and forward to kitchen.',
      type: 'info',
      isRead: false,
      relatedOrderId: 'ord-live-02',
      createdAt: daysAgoIso(0, 0.08),
    },
  ];

  const security_logs: SecurityLog[] = [
    {
      id: 'sec-01',
      restaurantId,
      eventType: 'QR_VERIFIED',
      severity: 'info',
      ipAddress: '10.24.18.9',
      tokenPreview: 'DE-T02-****',
      tableNumber: 'T02',
      details: 'Table 02 QR token verified and session opened',
      createdAt: daysAgoIso(0, 0.5),
    },
    {
      id: 'sec-02',
      restaurantId,
      eventType: 'QR_EXPIRED_BLOCKED',
      severity: 'warning',
      ipAddress: '10.24.19.44',
      tokenPreview: 'DE-T01-EXPI****',
      tableNumber: 'T01',
      details: 'Rejected expired QR token scan attempt during shift audit',
      createdAt: daysAgoIso(0, 2.5),
    },
  ];

  return {
    schemaVersion: CURRENT_SCHEMA_VERSION,
    profiles,
    restaurants,
    restaurant_staff,
    restaurant_tables: tables,
    qr_tokens,
    table_sessions,
    session_members,
    waiter_requests,
    otp_verifications: [],
    menu_categories: categories,
    menu_items,
    carts,
    cart_items: [],
    orders,
    order_items,
    payments,
    order_status_history,
    notifications,
    security_logs,
    contact_submissions: [],
  };
}

let cachedDb: DatabaseSchema | null = null;

export function getDb(): DatabaseSchema {
  if (cachedDb) return cachedDb;
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  if (fs.existsSync(DB_FILE)) {
    try {
      const raw = fs.readFileSync(DB_FILE, 'utf8');
      const parsed = JSON.parse(raw) as DatabaseSchema;
      if (parsed.schemaVersion === CURRENT_SCHEMA_VERSION) {
        cachedDb = parsed;
        return cachedDb;
      }
    } catch {
      // Fallback to fresh seed if corrupted or older schema version
    }
  }
  cachedDb = createInitialSeed();
  saveDb();
  return cachedDb;
}

export function saveDb(): void {
  if (!cachedDb) return;
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  const tmpFile = `${DB_FILE}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(cachedDb, null, 2), 'utf8');
  fs.renameSync(tmpFile, DB_FILE);
}

export function addSecurityLog(entry: Omit<SecurityLog, 'id' | 'createdAt'>) {
  const db = getDb();
  const log: SecurityLog = {
    id: `sec-${crypto.randomUUID().slice(0, 8)}`,
    createdAt: new Date().toISOString(),
    ...entry,
  };
  db.security_logs.unshift(log);
  if (db.security_logs.length > 200) {
    db.security_logs = db.security_logs.slice(0, 200);
  }
  saveDb();
  return log;
}

export function createNotification(entry: Omit<AppNotification, 'id' | 'createdAt' | 'isRead'>): AppNotification {
  const db = getDb();
  const notif: AppNotification = {
    id: `notif-${crypto.randomUUID().slice(0, 8)}`,
    createdAt: new Date().toISOString(),
    isRead: false,
    ...entry,
  };
  db.notifications.unshift(notif);
  if (db.notifications.length > 150) {
    db.notifications = db.notifications.slice(0, 150);
  }
  saveDb();
  return notif;
}

export function sanitizeProfile(p: StoredProfile): UserProfile {
  return {
    id: p.id,
    email: p.email,
    fullName: p.fullName,
    phone: p.phone,
    role: p.role,
    dietaryPreference: p.dietaryPreference,
    emailVerified: p.emailVerified,
    avatarColor: p.avatarColor,
    favoriteItemIds: p.favoriteItemIds,
    createdAt: p.createdAt,
  };
}

export function hydrateMenu(restaurantId: string): { categories: MenuCategory[]; items: MenuItem[] } {
  const db = getDb();
  const categories = db.menu_categories
    .filter((c) => c.restaurantId === restaurantId && c.isActive)
    .sort((a, b) => a.sortOrder - b.sortOrder);
  const catMap = new Map(categories.map((c) => [c.id, c.name]));
  const items: MenuItem[] = db.menu_items
    .filter((i) => i.restaurantId === restaurantId)
    .map((i) => ({
      ...i,
      extraCategories: i.extraCategories || [],
      categoryName: catMap.get(i.categoryId) || 'Specials',
    }));
  return { categories, items };
}

export function hydrateSession(sessionId: string): TableSession | null {
  const db = getDb();
  const session = db.table_sessions.find((s) => s.id === sessionId);
  if (!session) return null;
  const table = db.restaurant_tables.find((t) => t.id === session.tableId);
  const members: SessionMember[] = db.session_members
    .filter((m) => m.sessionId === session.id)
    .map(({ scopedToken: _st, ...rest }) => rest);

  return {
    id: session.id,
    restaurantId: session.restaurantId,
    tableId: session.tableId,
    tableNumber: table?.tableNumber || 'T00',
    tableDisplayName: table?.displayName || 'Table',
    zone: table?.zone || 'Main Dining',
    qrTokenId: session.qrTokenId,
    inviteCode: session.inviteCode,
    status: session.status,
    otpVerified: Boolean(session.otpVerified),
    hostMemberId: session.hostMemberId,
    createdAt: session.createdAt,
    expiresAt: session.expiresAt,
    members,
  };
}

export function hydrateWaiterRequest(req: StoredWaiterRequest): WaiterRequest {
  const db = getDb();
  const table = db.restaurant_tables.find((t) => t.id === req.tableId);
  const waiter = req.assignedWaiterId ? db.profiles.find((p) => p.id === req.assignedWaiterId) : null;
  const latestOtp = db.otp_verifications
    .filter((o) => o.waiterRequestId === req.id)
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt))[0];

  let otpStatus: WaiterRequest['otpStatus'] = 'none';
  if (latestOtp) {
    if (latestOtp.isVerified) otpStatus = 'verified';
    else if (latestOtp.attempts >= latestOtp.maxAttempts) otpStatus = 'locked';
    else if (new Date(latestOtp.expiresAt).getTime() < Date.now()) otpStatus = 'expired';
    else otpStatus = 'sent';
  }

  return {
    ...req,
    tableNumber: table?.tableNumber || 'T00',
    tableDisplayName: table?.displayName || 'Table',
    assignedWaiterName: waiter?.fullName || null,
    otpStatus,
  };
}

export function computeDiscount(
  couponCode: string | null,
  subtotal: number
): { valid: boolean; discount: number; message: string } {
  if (!couponCode) return { valid: true, discount: 0, message: '' };
  const code = couponCode.trim().toUpperCase();
  if (code === 'EASE10') {
    const disc = Math.min(Math.round(subtotal * 0.1 * 100) / 100, 250);
    return { valid: true, discount: disc, message: '10% off applied (up to ₹250)' };
  }
  if (code === 'TABLE20') {
    if (subtotal < 1200) {
      return { valid: false, discount: 0, message: 'TABLE20 requires a minimum subtotal of ₹1,200' };
    }
    const disc = Math.min(Math.round(subtotal * 0.2 * 100) / 100, 500);
    return { valid: true, discount: disc, message: '20% group table discount applied' };
  }
  if (code === 'WELCOME150') {
    if (subtotal < 750) {
      return { valid: false, discount: 0, message: 'WELCOME150 requires a minimum subtotal of ₹750' };
    }
    return { valid: true, discount: 150, message: '₹150 welcome savings applied' };
  }
  return { valid: false, discount: 0, message: 'Invalid coupon code' };
}

export function hydrateCart(sessionId: string) {
  const db = getDb();
  const session = db.table_sessions.find((s) => s.id === sessionId);
  if (!session) return null;
  const restaurant = db.restaurants.find((r) => r.id === session.restaurantId);
  let cart = db.carts.find((c) => c.sessionId === sessionId);
  if (!cart) {
    cart = {
      id: `cart-${crypto.randomUUID().slice(0, 8)}`,
      sessionId,
      couponCode: null,
      updatedAt: new Date().toISOString(),
    };
    db.carts.push(cart);
    saveDb();
  }

  const rawItems = db.cart_items.filter((ci) => ci.cartId === cart!.id);
  const items = rawItems.map((ci) => {
    const menu = db.menu_items.find((m) => m.id === ci.menuItemId);
    const member = db.session_members.find((m) => m.id === ci.addedByMemberId);
    return {
      id: ci.id,
      cartId: ci.cartId,
      menuItemId: ci.menuItemId,
      itemName: menu?.name || 'Dish',
      imageUrl: menu?.imageUrl || null,
      visualVariant: menu?.visualVariant,
      isVeg: menu?.isVeg ?? true,
      addedByMemberId: ci.addedByMemberId,
      addedByName: member?.guestName || 'Guest',
      addedByColor: member?.avatarColor || '#987354',
      quantity: ci.quantity,
      unitPriceInr: ci.unitPriceInr,
      selectedSpice: ci.selectedSpice,
      selectedAddons: ci.selectedAddons,
      specialInstructions: ci.specialInstructions,
      createdAt: ci.createdAt,
    };
  });

  const subtotalInr =
    Math.round(
      items.reduce((sum, item) => {
        const addonSum = item.selectedAddons.reduce((a, b) => a + b.priceInr, 0);
        return sum + (item.unitPriceInr + addonSum) * item.quantity;
      }, 0) * 100
    ) / 100;

  const taxRate = (restaurant?.taxRate ?? 5) / 100;
  const serviceRate = (restaurant?.serviceChargeRate ?? 5) / 100;
  const discountEval = computeDiscount(cart.couponCode, subtotalInr);
  const discountInr = discountEval.valid ? discountEval.discount : 0;
  const taxableBase = Math.max(0, subtotalInr - discountInr);
  const taxInr = Math.round(taxableBase * taxRate * 100) / 100;
  const serviceChargeInr = Math.round(taxableBase * serviceRate * 100) / 100;
  const totalInr = Math.round((taxableBase + taxInr + serviceChargeInr) * 100) / 100;

  return {
    id: cart.id,
    sessionId,
    couponCode: discountEval.valid ? cart.couponCode : null,
    items,
    subtotalInr,
    taxInr,
    serviceChargeInr,
    discountInr,
    totalInr,
  };
}

export function hydrateOrder(orderId: string): OrderRecord | null {
  const db = getDb();
  const order = db.orders.find((o) => o.id === orderId);
  if (!order) return null;
  const table = db.restaurant_tables.find((t) => t.id === order.tableId);
  const items = db.order_items.filter((oi) => oi.orderId === order.id);
  const statusHistory = db.order_status_history
    .filter((h) => h.orderId === order.id)
    .sort((a, b) => a.createdAt.localeCompare(b.createdAt));
  const payment = db.payments.find((p) => p.orderId === order.id) || null;
  return {
    ...order,
    tableNumber: table?.tableNumber || 'T00',
    items,
    statusHistory,
    payment,
  };
}

export function hydrateStaffList(restaurantId: string): RestaurantStaffMember[] {
  const db = getDb();
  return db.restaurant_staff
    .filter((s) => s.restaurantId === restaurantId)
    .map((s) => {
      const p = db.profiles.find((pr) => pr.id === s.profileId);
      return {
        ...s,
        fullName: p?.fullName || 'Staff Member',
        email: p?.email || '',
      };
    });
}
