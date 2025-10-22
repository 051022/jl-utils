/**
 * @fileoverview 通用验证工具库
 * @author jinlin
 * @version 1.0.0
 */

class Validator {
  constructor() {
    this.rules = {};
  }

  /**
   * 验证是否为邮箱格式
   * @param {string} email - 邮箱地址
   * @returns {boolean}
   */
  static isEmail(email) {
    if (typeof email !== 'string') return false;
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    return emailRegex.test(email);
  }

  /**
   * 验证是否为手机号（中国）
   * @param {string} phone - 手机号
   * @returns {boolean}
   */
  static isPhone(phone) {
    if (typeof phone !== 'string') return false;
    const phoneRegex = /^1[3-9]\d{9}$/;
    return phoneRegex.test(phone);
  }

  /**
   * 验证是否为身份证号（中国）
   * @param {string} idCard - 身份证号
   * @returns {boolean}
   */
  static isIdCard(idCard) {
    if (typeof idCard !== 'string') return false;
    
    // 简单格式验证
    const idCardRegex = /(^\d{15}$)|(^\d{17}(\d|X|x)$)/;
    if (!idCardRegex.test(idCard)) return false;

    // 详细验证（18位身份证）
    if (idCard.length === 18) {
      const weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
      const checkCodes = ['1', '0', 'X', '9', '8', '7', '6', '5', '4', '3', '2'];
      
      let sum = 0;
      for (let i = 0; i < 17; i++) {
        sum += parseInt(idCard[i]) * weights[i];
      }
      
      const mod = sum % 11;
      return idCard[17].toUpperCase() === checkCodes[mod];
    }
    
    return true;
  }

  /**
   * 验证是否为URL
   * @param {string} url - URL地址
   * @returns {boolean}
   */
  static isURL(url) {
    if (typeof url !== 'string') return false;
    try {
      new URL(url);
      return true;
    } catch {
      return false;
    }
  }

  /**
   * 验证是否为数字
   * @param {*} value - 要验证的值
   * @returns {boolean}
   */
  static isNumber(value) {
    return !isNaN(parseFloat(value)) && isFinite(value);
  }

  /**
   * 验证是否为整数
   * @param {*} value - 要验证的值
   * @returns {boolean}
   */
  static isInteger(value) {
    return Validator.isNumber(value) && Number.isInteger(Number(value));
  }

  /**
   * 验证是否为空
   * @param {*} value - 要验证的值
   * @returns {boolean}
   */
  static isEmpty(value) {
    if (value === null || value === undefined) return true;
    if (typeof value === 'string') return value.trim().length === 0;
    if (Array.isArray(value)) return value.length === 0;
    if (typeof value === 'object') return Object.keys(value).length === 0;
    return false;
  }

  /**
   * 验证字符串长度是否在范围内
   * @param {string} str - 字符串
   * @param {number} min - 最小长度
   * @param {number} max - 最大长度
   * @returns {boolean}
   */
  static isLength(str, min, max) {
    if (typeof str !== 'string') return false;
    const length = str.trim().length;
    return length >= min && length <= max;
  }

  /**
   * 验证数字是否在范围内
   * @param {number} num - 数字
   * @param {number} min - 最小值
   * @param {number} max - 最大值
   * @returns {boolean}
   */
  static isInRange(num, min, max) {
    if (!Validator.isNumber(num)) return false;
    const number = Number(num);
    return number >= min && number <= max;
  }

  /**
   * 验证是否包含中文
   * @param {string} str - 字符串
   * @returns {boolean}
   */
  static containsChinese(str) {
    if (typeof str !== 'string') return false;
    const chineseRegex = /[\u4e00-\u9fa5]/;
    return chineseRegex.test(str);
  }

  /**
   * 验证是否只包含字母和数字
   * @param {string} str - 字符串
   * @returns {boolean}
   */
  static isAlphanumeric(str) {
    if (typeof str !== 'string') return false;
    const alphanumericRegex = /^[a-zA-Z0-9]+$/;
    return alphanumericRegex.test(str);
  }

  /**
   * 验证密码强度
   * @param {string} password - 密码
   * @param {object} options - 选项
   * @returns {object} {isValid: boolean, strength: string}
   */
  static validatePassword(password, options = {}) {
    const {
      minLength = 8,
      requireUppercase = true,
      requireLowercase = true,
      requireNumbers = true,
      requireSpecialChars = true
    } = options;

    if (typeof password !== 'string') {
      return { isValid: false, strength: 'weak', errors: ['密码必须是字符串'] };
    }

    const errors = [];
    let score = 0;

    // 长度检查
    if (password.length >= minLength) {
      score += 1;
    } else {
      errors.push(`密码长度至少为${minLength}位`);
    }

    // 大写字母检查
    if (requireUppercase && /[A-Z]/.test(password)) {
      score += 1;
    } else if (requireUppercase) {
      errors.push('密码必须包含大写字母');
    }

    // 小写字母检查
    if (requireLowercase && /[a-z]/.test(password)) {
      score += 1;
    } else if (requireLowercase) {
      errors.push('密码必须包含小写字母');
    }

    // 数字检查
    if (requireNumbers && /\d/.test(password)) {
      score += 1;
    } else if (requireNumbers) {
      errors.push('密码必须包含数字');
    }

    // 特殊字符检查
    if (requireSpecialChars && /[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]/.test(password)) {
      score += 1;
    } else if (requireSpecialChars) {
      errors.push('密码必须包含特殊字符');
    }

    let strength = 'weak';
    if (score >= 4) strength = 'strong';
    else if (score >= 3) strength = 'medium';

    return {
      isValid: errors.length === 0,
      strength,
      score,
      errors
    };
  }

  /**
   * 验证日期格式
   * @param {string} date - 日期字符串
   * @param {string} format - 格式 (YYYY-MM-DD, DD/MM/YYYY, etc.)
   * @returns {boolean}
   */
  static isDate(date, format = 'YYYY-MM-DD') {
    if (typeof date !== 'string') return false;

    let regex;
    switch (format) {
      case 'YYYY-MM-DD':
        regex = /^\d{4}-\d{2}-\d{2}$/;
        break;
      case 'DD/MM/YYYY':
        regex = /^\d{2}\/\d{2}\/\d{4}$/;
        break;
      case 'MM-DD-YYYY':
        regex = /^\d{2}-\d{2}-\d{4}$/;
        break;
      default:
        regex = /^\d{4}-\d{2}-\d{2}$/;
    }

    if (!regex.test(date)) return false;

    // 进一步验证日期有效性
    const dateObj = new Date(date);
    return dateObj instanceof Date && !isNaN(dateObj);
  }

  /**
   * 批量验证
   * @param {object} data - 要验证的数据对象
   * @param {object} rules - 验证规则
   * @returns {object} {isValid: boolean, errors: object}
   */
  static validate(data, rules) {
    const errors = {};
    let isValid = true;

    for (const [field, fieldRules] of Object.entries(rules)) {
      const value = data[field];
      const fieldErrors = [];

      for (const rule of fieldRules) {
        const { validator, message, params = [] } = rule;
        
        if (typeof validator === 'function') {
          if (!validator(value, ...params)) {
            fieldErrors.push(message);
          }
        } else if (typeof Validator[validator] === 'function') {
          if (!Validator[validator](value, ...params)) {
            fieldErrors.push(message);
          }
        }
      }

      if (fieldErrors.length > 0) {
        errors[field] = fieldErrors;
        isValid = false;
      }
    }

    return { isValid, errors };
  }

  /**
   * 添加自定义验证规则
   * @param {string} name - 规则名称
   * @param {function} validator - 验证函数
   */
  static addRule(name, validator) {
    if (typeof validator !== 'function') {
      throw new Error('验证器必须是一个函数');
    }
    Validator[name] = validator;
  }
}

// 导出默认实例和类
const validator = new Validator();
module.exports = validator;
module.exports.Validator = Validator;
module.exports.default = validator;